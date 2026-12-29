//! BlueZ over the system D-Bus: a discovery session of our own for a few seconds, then what it
//! heard. BlueZ's default policy lets any local user do this; in Docker the container needs the
//! host's D-Bus socket mounted.

use super::{Advert, Heard};
use anyhow::{Context, Result, bail};
use std::collections::HashMap;
use std::time::Duration;
use zbus::{Connection, OwnedObjectPath, OwnedVariant, Variant};

type Properties = HashMap<String, OwnedVariant>;
type Objects = HashMap<OwnedObjectPath, HashMap<String, Properties>>;

async fn objects(conn: &Connection) -> zbus::Result<Objects> {
    conn.call_method(Some("org.bluez"), "/", Some("org.freedesktop.DBus.ObjectManager"), "GetManagedObjects", &())
        .await?
        .body()
        .deserialize()
}

async fn adapter_call(conn: &Connection, adapter: &str, method: &str) -> zbus::Result<()> {
    conn.call_method(Some("org.bluez"), adapter, Some("org.bluez.Adapter1"), method, &()).await.map(drop)
}

/// Listens for `listen` with the first powered adapter and returns the devices heard meanwhile
/// (plus any connected to this machine, which don't advertise).
pub async fn scan(listen: Duration) -> Result<Heard> {
    let conn = Connection::system().await.context("can't reach the system D-Bus (in Docker, mount /run/dbus/system_bus_socket)")?;
    let mut adapters: Vec<String> = objects(&conn)
        .await
        .context("BlueZ isn't running")?
        .into_iter()
        .filter(|(_, ifaces)| ifaces.get("org.bluez.Adapter1").is_some_and(|a| matches!(a.get("Powered").map(|v| &**v), Some(Variant::Bool(true)))))
        .map(|(path, _)| path.as_str().to_string())
        .collect();
    adapters.sort();
    let Some(adapter) = adapters.into_iter().next() else { bail!("there's no Bluetooth adapter, or it's switched off") };

    // BlueZ ends our discovery if we go away; another program's discovery serves just as well.
    let ours = match adapter_call(&conn, &adapter, "StartDiscovery").await {
        Ok(()) => true,
        Err(zbus::Error::MethodError(name, _, _)) if name.as_str() == "org.bluez.Error.InProgress" => false,
        Err(e) => return Err(e).context("BlueZ wouldn't start a scan"),
    };
    tokio::time::sleep(listen).await;
    let found = objects(&conn).await;
    if ours {
        let _ = adapter_call(&conn, &adapter, "StopDiscovery").await;
    }
    let prefix = format!("{adapter}/");
    let adverts = found?
        .into_iter()
        .filter(|(path, _)| path.as_str().starts_with(&prefix))
        .filter_map(|(_, ifaces)| advert(ifaces.get("org.bluez.Device1")?))
        // Only devices heard just now have an RSSI; the rest are remembered from earlier.
        .filter(|a| a.rssi.is_some() || a.connected)
        .collect();
    Ok(Heard { adapter: adapter.rsplit('/').next().unwrap_or_default().to_string(), adverts })
}

fn string(v: &Variant) -> Option<String> {
    match v {
        Variant::Str(s) => Some(s.as_str().to_string()),
        Variant::Variant(inner) => string(inner),
        _ => None,
    }
}

fn bytes(v: &Variant) -> Vec<u8> {
    match v {
        Variant::Variant(inner) => bytes(inner),
        Variant::Array(a) => a.iter().filter_map(|b| if let Variant::U8(b) = b { Some(*b) } else { None }).collect(),
        _ => vec![],
    }
}

/// An org.bluez.Device1's properties.
fn advert(p: &Properties) -> Option<Advert> {
    let get = |key: &str| p.get(key).map(|v| &**v);
    let flag = |key: &str| matches!(get(key), Some(Variant::Bool(true)));
    let mut uuids: Vec<String> = match get("UUIDs") {
        Some(Variant::Array(a)) => a.iter().filter_map(string).collect(),
        _ => vec![],
    };
    // Service data comes keyed by service UUID, which says as much as advertising the UUID.
    if let Some(Variant::Dict(d)) = get("ServiceData") {
        uuids.extend(d.iter().filter_map(|(k, _)| string(k)));
    }
    Some(Advert {
        address: get("Address").and_then(string)?,
        random: get("AddressType").and_then(string).as_deref() == Some("random"),
        name: get("Name").and_then(string),
        icon: get("Icon").and_then(string),
        class: match get("Class") {
            Some(Variant::U32(c)) => Some(*c),
            _ => None,
        },
        appearance: match get("Appearance") {
            Some(Variant::U16(a)) => Some(*a),
            _ => None,
        },
        rssi: match get("RSSI") {
            Some(Variant::I16(r)) => Some(*r),
            _ => None,
        },
        paired: flag("Paired"),
        connected: flag("Connected"),
        manufacturer: match get("ManufacturerData") {
            Some(Variant::Dict(d)) => d.iter().filter_map(|(k, v)| if let Variant::U16(id) = k { Some((*id, bytes(v))) } else { None }).collect(),
            _ => vec![],
        },
        uuids,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Device properties shaped as BlueZ sends them, through zbus's own decoding.
    #[test]
    fn reads_device_properties() {
        let mfr: HashMap<u16, Variant> = HashMap::from([(0x004C, Variant::from(vec![0x12u8, 0x02, 0x00, 0x01]))]);
        let service_data: HashMap<&str, Variant> = HashMap::from([("0000feed-0000-1000-8000-00805f9b34fb", Variant::from(vec![1u8]))]);
        let props: HashMap<&str, Variant> = HashMap::from([
            ("Address", Variant::from("D4:0A:11:22:33:44")),
            ("AddressType", Variant::from("random")),
            ("Name", Variant::from("Keys")),
            ("Icon", Variant::from("phone")),
            ("RSSI", Variant::from(-71i16)),
            ("Appearance", Variant::from(0x0200u16)),
            ("Class", Variant::from(0x5a020cu32)),
            ("Paired", Variant::from(false)),
            ("Connected", Variant::from(true)),
            ("UUIDs", Variant::from(vec!["0000180d-0000-1000-8000-00805f9b34fb"])),
            ("ManufacturerData", Variant::from(mfr)),
            ("ServiceData", Variant::from(service_data)),
        ]);
        let msg = zbus::Message::method_call("/", "Test").build(&props).unwrap();
        let decoded: Properties = msg.body().deserialize().unwrap();
        let a = advert(&decoded).unwrap();
        assert_eq!(
            a,
            Advert {
                address: "D4:0A:11:22:33:44".into(),
                random: true,
                name: Some("Keys".into()),
                icon: Some("phone".into()),
                class: Some(0x5a020c),
                appearance: Some(0x0200),
                rssi: Some(-71),
                paired: false,
                connected: true,
                manufacturer: vec![(0x004C, vec![0x12, 0x02, 0x00, 0x01])],
                uuids: vec!["0000180d-0000-1000-8000-00805f9b34fb".into(), "0000feed-0000-1000-8000-00805f9b34fb".into()],
            }
        );
        // No address, no device.
        assert_eq!(advert(&HashMap::new()), None);
    }
}
