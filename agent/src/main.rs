mod agent;
mod api;
mod classify;
mod config;
mod connection;
mod history;
mod model;
mod net;
mod oui;
mod schedule;
mod store;

use anyhow::Result;
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::time::Duration;

#[derive(Parser)]
#[command(name = "netthing", version, about = "Network scanner, device inventory and monitoring agent")]
struct Cli {
    /// Directory for config, database and OUI data
    #[arg(long, global = true, env = "NETTHING_DATA_DIR")]
    data_dir: Option<PathBuf>,
    /// Network interface to use (default: interface with the default route)
    #[arg(long, short, global = true)]
    interface: Option<String>,
    /// Output JSON instead of tables
    #[arg(long, global = true)]
    json: bool,
    #[command(subcommand)]
    cmd: Cmd,
}

#[derive(Subcommand)]
enum Cmd {
    /// Run the agent: background monitoring, REST API and web UI
    Serve {
        /// Listen address, e.g. 0.0.0.0:7878
        #[arg(long)]
        listen: Option<String>,
    },
    /// Scan the local network once and list devices
    Scan,
    /// List devices stored in the inventory
    Devices,
    /// Show local network and internet details
    Info,
    /// Ping a host
    Ping {
        host: String,
        #[arg(short, long, default_value_t = 5)]
        count: u32,
    },
    /// Trace the route to a host
    Trace { host: String },
    /// Scan TCP ports on a host
    Ports {
        host: String,
        /// Scan all 65535 ports instead of the common ones
        #[arg(long)]
        all: bool,
    },
    /// Send a Wake-on-LAN packet
    Wol { mac: String },
    /// Measure internet download/upload speed
    Speedtest,
    /// Download the latest IEEE MAC vendor database
    OuiUpdate,
    /// Exit successfully if the agent on this machine answers (container health checks)
    #[command(hide = true)]
    Healthcheck,
    /// Show the pairing QR code / token for the mobile app
    Pair {
        /// Generate a new API token (existing apps must re-pair)
        #[arg(long)]
        rotate: bool,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    tracing_subscriber::fmt()
        .with_env_filter(
            tracing_subscriber::EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| "netthing=info,warn".into()),
        )
        // stdout is for command output (`--json`).
        .with_writer(std::io::stderr)
        .init();
    // The data directory holds the API token and a map of the network: for this user only.
    #[cfg(unix)]
    unsafe {
        libc::umask(0o077);
    }
    raise_fd_limit();
    let cli = Cli::parse();
    let dir = config::data_dir(cli.data_dir.as_deref());
    let mut cfg = config::Config::load_or_create(&dir)?;
    if cli.interface.is_some() {
        cfg.interface = cli.interface.clone();
    }

    match cli.cmd {
        Cmd::Serve { listen } => {
            if let Some(l) = listen {
                cfg.listen = l;
            }
            serve(cfg, dir).await
        }
        Cmd::Scan => {
            let a = agent::Agent::new(cfg, dir)?;
            eprintln!("Scanning... (run as root/administrator for the most complete results)");
            let devices = a.scan().await?;
            print_devices(&devices, cli.json);
            Ok(())
        }
        Cmd::Devices => {
            let a = agent::Agent::new(cfg, dir)?;
            let mut d = a.store.devices()?;
            agent::sort_devices(&mut d);
            print_devices(&d, cli.json);
            Ok(())
        }
        Cmd::Info => {
            let lan = net::local_network(cfg.interface.as_deref())?;
            let inet = net::internet::info().await;
            if cli.json {
                println!("{}", serde_json::json!({ "network": lan.info, "internet": inet }));
            } else {
                let n = &lan.info;
                println!("Interface   {}", n.interface);
                println!("Local IP    {} ({})", n.local_ip, n.cidr);
                println!("MAC         {}", n.mac.as_deref().unwrap_or("-"));
                println!("Gateway     {} {}", n.gateway_ip.as_deref().unwrap_or("-"), n.gateway_mac.as_deref().unwrap_or(""));
                println!("DNS         {}", n.dns_servers.join(", "));
                if let Some(s) = n.link_speed_mbps {
                    println!("Link speed  {s} Mbps");
                }
                println!("Internet    {}", if inet.online { "online" } else { "OFFLINE" });
                println!("Public IP   {}", inet.public_ip.as_deref().unwrap_or("-"));
                println!("ISP         {}", inet.isp.as_deref().unwrap_or("-"));
                println!(
                    "Location    {}",
                    [&inet.city, &inet.region, &inet.country].iter().filter_map(|s| s.as_deref()).collect::<Vec<_>>().join(", ")
                );
            }
            Ok(())
        }
        Cmd::Ping { host, count } => {
            let r = net::ping::ping(&host, count, Duration::from_secs(1)).await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&r)?);
            } else {
                for (i, s) in r.samples.iter().enumerate() {
                    match s {
                        Some(ms) => println!("seq={i} time={ms:.1} ms"),
                        None => println!("seq={i} timeout"),
                    }
                }
                println!(
                    "{}: {}/{} received, min/avg/max = {}/{}/{} ms",
                    r.host,
                    r.received,
                    r.sent,
                    fmt_ms(r.min_ms),
                    fmt_ms(r.avg_ms),
                    fmt_ms(r.max_ms)
                );
            }
            Ok(())
        }
        Cmd::Trace { host } => {
            let hops = net::trace::trace(&host, 30).await?;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&hops)?);
            } else {
                for h in hops {
                    println!("{:>3}  {:<40} {}", h.ttl, h.host.as_deref().unwrap_or("*"), fmt_ms(h.rtt_ms));
                }
            }
            Ok(())
        }
        Cmd::Ports { host, all } => {
            let ip = net::resolve(&host).await?;
            let ports: Vec<u16> = if all { (1..=65535).collect() } else { net::ports::TOP_PORTS.to_vec() };
            eprintln!("Scanning {} ports on {ip}...", ports.len());
            let res = net::ports::scan(ip, &ports, Duration::from_millis(1000), true).await;
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&res)?);
            } else if res.is_empty() {
                println!("No open ports found");
            } else {
                for p in res {
                    println!("{:>5}/tcp  {:<22} {}", p.port, p.service, net::printable(&p.banner.unwrap_or_default()));
                }
            }
            Ok(())
        }
        Cmd::Wol { mac } => {
            let lan = net::local_network(cfg.interface.as_deref()).ok();
            let bcast = lan.map(|l| net::wol::subnet_broadcast(l.ip, l.prefix));
            net::wol::wake(&mac, bcast).await?;
            println!("Magic packet sent to {mac}");
            Ok(())
        }
        Cmd::Speedtest => {
            eprintln!("Running speed test (about 20 seconds)...");
            let r = net::speedtest::run().await?;
            if let Ok(a) = agent::Agent::new(cfg, dir) {
                let _ = a.store.add_speedtest(&r);
            }
            if cli.json {
                println!("{}", serde_json::to_string_pretty(&r)?);
            } else {
                println!("Download  {:.1} Mbps", r.download_mbps);
                println!("Upload    {:.1} Mbps", r.upload_mbps);
                println!("Latency   {:.1} ms (jitter {:.1} ms)", r.latency_ms, r.jitter_ms);
                println!("Server    {}", r.server);
            }
            Ok(())
        }
        Cmd::OuiUpdate => {
            let n = oui::update(&dir).await?;
            println!("Downloaded {n} vendor prefixes to {}", dir.join("oui.csv").display());
            Ok(())
        }
        Cmd::Healthcheck => {
            let port = cfg.listen.rsplit(':').next().unwrap_or("7878");
            let res = net::lan_http_client()?.get(format!("http://127.0.0.1:{port}/health")).send().await;
            match res {
                Ok(r) if r.status().is_success() => Ok(()),
                _ => anyhow::bail!("the agent isn't answering on port {port}"),
            }
        }
        Cmd::Pair { rotate } => {
            if rotate {
                cfg.token = config::new_token();
                cfg.save(&dir)?;
                println!("Token rotated. Restart the agent for it to take effect.");
            }
            print_pairing(&cfg);
            Ok(())
        }
    }
}

/// A scan holds a socket per port probe across dozens of hosts at once, which can pass the
/// common 1024 soft limit. Running out makes every other connection fail too, which shows up
/// as false "internet down" alerts, so raise the soft limit toward the hard one.
#[cfg(unix)]
fn raise_fd_limit() {
    // 10240 is macOS's OPEN_MAX; asking for more there fails even when the hard limit is higher.
    const WANT: libc::rlim_t = 10240;
    unsafe {
        let mut lim: libc::rlimit = std::mem::zeroed();
        if libc::getrlimit(libc::RLIMIT_NOFILE, &mut lim) != 0 || lim.rlim_cur >= WANT {
            return;
        }
        lim.rlim_cur = WANT.min(lim.rlim_max);
        if libc::setrlimit(libc::RLIMIT_NOFILE, &lim) != 0 {
            tracing::debug!("could not raise the open-file limit");
        }
    }
}

#[cfg(not(unix))]
fn raise_fd_limit() {}

async fn serve(cfg: config::Config, dir: PathBuf) -> Result<()> {
    let listen = cfg.listen.clone();
    let advertise = cfg.advertise_mdns;
    let a = agent::Agent::new(cfg.clone(), dir.clone())?;
    tracing::info!("data directory: {}", dir.display());
    // macOS/Windows ship no vendor database; fetch the IEEE one on first run.
    if !dir.join("oui.csv").exists() {
        let a = a.clone();
        tokio::spawn(async move {
            match oui::update(&a.data_dir).await {
                Ok(n) => {
                    *a.oui.write().unwrap() = oui::OuiDb::load(&a.data_dir);
                    tracing::info!("downloaded {n} MAC vendor prefixes");
                }
                Err(e) => tracing::warn!("vendor database download failed (run `netthing oui-update` later): {e:#}"),
            }
        });
    }
    a.spawn_monitors();

    let listener = tokio::net::TcpListener::bind(&listen).await?;
    let port = listener.local_addr()?.port();
    let _mdns = if advertise {
        net::local_network(cfg.interface.as_deref())
            .ok()
            .and_then(|l| net::mdns::advertise(l.ip.into(), port))
    } else {
        None
    };
    print_pairing(&cfg);
    axum::serve(listener, api::router(a).into_make_service_with_connect_info::<std::net::SocketAddr>())
        .with_graceful_shutdown(shutdown_signal())
        .await?;
    tracing::info!("stopped");
    Ok(())
}

/// Ctrl-C, or SIGTERM from systemd/launchd stopping the service.
async fn shutdown_signal() {
    #[cfg(unix)]
    {
        let mut term = tokio::signal::unix::signal(tokio::signal::unix::SignalKind::terminate()).expect("SIGTERM handler");
        tokio::select! {
            _ = tokio::signal::ctrl_c() => {}
            _ = term.recv() => {}
        }
    }
    #[cfg(not(unix))]
    let _ = tokio::signal::ctrl_c().await;
}

fn print_pairing(cfg: &config::Config) {
    let port = cfg.listen.rsplit(':').next().unwrap_or("7878");
    let ip = net::local_network(cfg.interface.as_deref())
        .map(|l| l.ip.to_string())
        .unwrap_or_else(|_| "127.0.0.1".into());
    let url = format!("http://{ip}:{port}");
    let mut link = format!("netthing://pair?url={url}&token={}", cfg.token);
    if let Some(remote) = &cfg.public_url {
        link.push_str(&format!("&remote={remote}"));
    }
    println!("\nWeb UI:    {url}/");
    println!("API token: {}", cfg.token);
    println!("Scan this QR code with the netthing mobile app to pair:\n");
    if let Ok(code) = qrcode::QrCode::new(link.as_bytes()) {
        let s = code
            .render::<qrcode::render::unicode::Dense1x2>()
            .dark_color(qrcode::render::unicode::Dense1x2::Light)
            .light_color(qrcode::render::unicode::Dense1x2::Dark)
            .build();
        println!("{s}\n");
    }
}

fn fmt_ms(v: Option<f64>) -> String {
    v.map(|v| format!("{v:.1}")).unwrap_or_else(|| "-".into())
}

fn print_devices(devices: &[model::Device], json: bool) {
    if json {
        println!("{}", serde_json::to_string_pretty(devices).unwrap());
        return;
    }
    println!(
        "{:<16} {:<18} {:<15} {:<28} {:<26} STATE",
        "IP", "MAC", "TYPE", "NAME", "VENDOR"
    );
    for d in devices {
        // Names come from the devices themselves.
        let trunc = |s: &str, n: usize| net::printable(s).chars().take(n).collect::<String>();
        println!(
            "{:<16} {:<18} {:<15} {:<28} {:<26} {}",
            d.ip.as_deref().unwrap_or("-"),
            d.mac.as_deref().unwrap_or("-"),
            d.kind,
            trunc(&d.display_name(), 27),
            trunc(d.vendor.as_deref().unwrap_or("-"), 25),
            if d.online { "online" } else { "offline" }
        );
    }
    let online = devices.iter().filter(|d| d.online).count();
    println!("\n{online} online, {} total", devices.len());
}
