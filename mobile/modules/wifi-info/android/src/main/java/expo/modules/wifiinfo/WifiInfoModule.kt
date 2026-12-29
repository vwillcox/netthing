package expo.modules.wifiinfo

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.net.wifi.WifiInfo
import android.net.wifi.WifiManager
import android.os.Build
import expo.modules.kotlin.exception.Exceptions
import expo.modules.kotlin.modules.Module
import expo.modules.kotlin.modules.ModuleDefinition

/**
 * The phone's own Wi-Fi link: standard, frequency, signal and link rate. None of these need
 * location permission (only the network name and BSSID do, and those are left out).
 */
class WifiInfoModule : Module() {
  private val context: Context
    get() = appContext.reactContext ?: throw Exceptions.ReactContextLost()

  override fun definition() = ModuleDefinition {
    Name("WifiInfo")

    AsyncFunction("get") {
      val cm = context.getSystemService(Context.CONNECTIVITY_SERVICE) as ConnectivityManager
      val caps = cm.getNetworkCapabilities(cm.activeNetwork)
      if (caps == null || !caps.hasTransport(NetworkCapabilities.TRANSPORT_WIFI)) {
        return@AsyncFunction null
      }
      val info: WifiInfo = (if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) caps.transportInfo as? WifiInfo else null)
        ?: @Suppress("DEPRECATION") (context.applicationContext.getSystemService(Context.WIFI_SERVICE) as WifiManager).connectionInfo
      mapOf(
        // WifiInfo.WIFI_STANDARD_*: 1 legacy, 4 11n, 5 11ac, 6 11ax, 7 11ad, 8 11be.
        "standard" to (if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.R) info.wifiStandard else null),
        "frequency" to info.frequency,
        "rssi" to info.rssi,
        "linkSpeed" to info.linkSpeed,
        "rxLinkSpeed" to (if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) info.rxLinkSpeedMbps else null),
        "txLinkSpeed" to (if (Build.VERSION.SDK_INT >= Build.VERSION_CODES.Q) info.txLinkSpeedMbps else null),
        "model" to "${Build.MANUFACTURER.replaceFirstChar { it.uppercase() }} ${Build.MODEL}",
        "os" to "Android ${Build.VERSION.RELEASE}"
      )
    }
  }
}
