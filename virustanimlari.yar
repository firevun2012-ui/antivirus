/*
VirüsSavar - 50 Adet Virüs Tanımı
*/

rule SMS_Bomber {
    strings: $a = "sms" $b = "bomb" $c = "bomber"
    condition: $a and ($b or $c)
}

rule Bank_Phishing {
    strings: $a = "bank" $b = "phish" $c = "hesap" $d = "şifre"
    condition: 2 of them
}

rule Fake_WhatsApp {
    strings: $a = "whatsapp" $b = "fake" $c = "sahte" $d = "hack"
    condition: $a and ($b or $c or $d)
}

rule Fake_Instagram {
    strings: $a = "instagram" $b = "fake" $c = "sahte" $d = "hack"
    condition: $a and ($b or $c or $d)
}

rule Spy_Camera {
    strings: $a = "camera" $b = "spy" $c = "gizli" $d = "kayıt"
    condition: 2 of them
}

rule Keylogger {
    strings: $a = "keylog" $b = "klavye" $c = "kaydedici"
    condition: any of them
}

rule Trojan_Horse {
    strings: $a = "trojan" $b = "truva" $c = "backdoor"
    condition: any of them
}

rule Ransomware {
    strings: $a = "ransom" $b = "fidye" $c = "şifrele" $d = "bitcoin"
    condition: 2 of them
}

rule Adware_Popup {
    strings: $a = "adware" $b = "reklam" $c = "popup" $d = "banner"
    condition: 2 of them
}

rule RootKit {
    strings: $a = "rootkit" $b = "root" $c = "kernel" $d = "driver"
    condition: 2 of them
}

rule Worm_Solucan {
    strings: $a = "worm" $b = "solucan" $c = "yayıl" $d = "kopyala"
    condition: 2 of them
}

rule Exploit {
    strings: $a = "exploit" $b = "açıktan" $c = "saldırı" $d = "hack"
    condition: 2 of them
}

rule Cryptominer {
    strings: $a = "miner" $b = "bitcoin" $c = "ethereum" $d = "kripto"
    condition: 2 of them
}

rule Infostealer {
    strings: $a = "steal" $b = "çal" $c = "şifre" $d = "bilgi"
    condition: 2 of them
}

rule Banking_Trojan {
    strings: $a = "bank" $b = "trojan" $c = "mobil" $d = "sms"
    condition: 2 of them
}

rule Fake_Update {
    strings: $a = "update" $b = "güncelle" $c = "fake" $d = "sahte"
    condition: $a and ($c or $d)
}

rule Crack_Keygen {
    strings: $a = "crack" $b = "keygen" $c = "patch" $d = "serial"
    condition: any of them
}

rule Hack_Tool {
    strings: $a = "hack" $b = "hacking" $c = "saldırı" $d = "tool"
    condition: 2 of them
}

rule DDoS_Tool {
    strings: $a = "ddos" $b = "flood" $c = "saldırı" $d = "attack"
    condition: 2 of them
}

rule RAT_Remote {
    strings: $a = "rat" $b = "remote" $c = "uzak" $d = "kontrol"
    condition: 2 of them
}

rule Screen_Recorder {
    strings: $a = "screen" $b = "record" $c = "ekran" $d = "kayıt"
    condition: 2 of them
}

rule Microphone_Spy {
    strings: $a = "microphone" $b = "mikrofon" $c = "kayıt" $d = "dinle"
    condition: 2 of them
}

rule GPS_Tracker {
    strings: $a = "gps" $b = "konum" $c = "track" $d = "izle"
    condition: 2 of them
}

rule Contact_Stealer {
    strings: $a = "contact" $b = "rehber" $c = "çal" $d = "steal"
    condition: 2 of them
}

rule File_Encryptor {
    strings: $a = "encrypt" $b = "şifrele" $c = "lock" $d = "kilit"
    condition: 2 of them
}

rule SMS_Interceptor {
    strings: $a = "sms" $b = "intercept" $c = "yakala" $d = "oku"
    condition: 2 of them
}

rule Call_Recorder {
    strings: $a = "call" $b = "arama" $c = "kayıt" $d = "record"
    condition: 2 of them
}

rule Fake_Antivirus {
    strings: $a = "antivirus" $b = "fake" $c = "sahte" $d = "virüs"
    condition: $a and ($b or $c)
}

rule Password_Stealer {
    strings: $a = "password" $b = "şifre" $c = "steal" $d = "çal"
    condition: 2 of them
}

rule Cookie_Stealer {
    strings: $a = "cookie" $b = "çerez" $c = "steal" $d = "çal"
    condition: 2 of them
}

rule Clipboard_Hijack {
    strings: $a = "clipboard" $b = "panoya" $c = "kopyala" $d = "değiştir"
    condition: 2 of them
}

rule AutoRun_Virus {
    strings: $a = "autorun" $b = "otomatik" $c = "başlat" $d = "startup"
    condition: 2 of them
}

rule Macro_Virus {
    strings: $a = "macro" $b = "makro" $c = "office" $d = "excel"
    condition: 2 of them
}

rule Script_Kiddie {
    strings: $a = "script" $b = "payload" $c = "exploit" $d = "hack"
    condition: 2 of them
}

rule Web_Shell {
    strings: $a = "shell" $b = "webshell" $c = "cmd" $d = "execute"
    condition: 2 of them
}

rule SQL_Injection {
    strings: $a = "sql" $b = "injection" $c = "union" $d = "select"
    condition: 2 of them
}

rule XSS_Attack {
    strings: $a = "xss" $b = "script" $c = "alert" $d = "cookie"
    condition: 2 of them
}

rule Phishing_Link {
    strings: $a = "http" $b = "phish" $c = "login" $d = "verify"
    condition: $b or ($a and $c)
}

rule Fake_Login {
    strings: $a = "login" $b = "signin" $c = "fake" $d = "sahte"
    condition: $a and ($c or $d)
}

rule CreditCard_Stealer {
    strings: $a = "credit" $b = "kart" $c = "steal" $d = "çal"
    condition: 2 of them
}

rule Payload_Dropper {
    strings: $a = "payload" $b = "dropper" $c = "indir" $d = "kur"
    condition: 2 of them
}

rule Obfuscated_Script {
    strings: $a = "eval" $b = "base64" $c = "decode" $d = "obfuscate"
    condition: 2 of them
}

rule Reverse_Shell {
    strings: $a = "reverse" $b = "shell" $c = "connect" $d = "backdoor"
    condition: 2 of them
}

rule Port_Scanner {
    strings: $a = "port" $b = "scan" $c = "nmap" $d = "socket"
    condition: 2 of them
}

rule Brute_Force {
    strings: $a = "brute" $b = "force" $c = "crack" $d = "password"
    condition: 2 of them
}

rule Proxy_Changer {
    strings: $a = "proxy" $b = "vpn" $c = "chang" $d = "anonym"
    condition: 2 of them
}

rule DNS_Changer {
    strings: $a = "dns" $b = "change" $c = "hijack" $d = "yönlendir"
    condition: 2 of them
}

rule Hosts_Editor {
    strings: $a = "hosts" $b = "edit" $c = "block" $d = "yönlendir"
    condition: 2 of them
}

rule Registry_Editor {
    strings: $a = "registry" $b = "regedit" $c = "kayıt" $d = "değiştir"
    condition: 2 of them
}

rule Service_Installer {
    strings: $a = "service" $b = "install" $c = "servis" $d = "kur"
    condition: 2 of them
}


rule Android_SMS_Stealer {
    strings: $a = "READ_SMS" $b = "SEND_SMS" $c = "sms_steal" $d = "messages"
    condition: 2 of them
}

rule Android_Contact_Stealer {
    strings: $a = "READ_CONTACTS" $b = "contacts_steal" $c = "rehber" $d = "copy_contact"
    condition: 2 of them
}

rule Android_Location_Tracker {
    strings: $a = "ACCESS_FINE_LOCATION" $b = "gps_track" $c = "konum_takip" $d = "location"
    condition: 2 of them
}

rule Android_Camera_Spy {
    strings: $a = "CAMERA" $b = "takepicture" $c = "photo_capture" $d = "camera_spy"
    condition: 2 of them
}

rule Android_Microphone_Spy {
    strings: $a = "RECORD_AUDIO" $b = "microphone" $c = "mikrofon_kayit" $d = "audio_record"
    condition: 2 of them
}

rule Android_Keylogger {
    strings: $a = "INPUT_METHOD" $b = "keylogger" $c = "klavye_kayit" $d = "keystroke"
    condition: 2 of them
}

rule Android_Ransomware {
    strings: $a = "encrypt" $b = "ransomware" $c = "fidye" $d = "kilitle"
    condition: 2 of them
}

rule Android_Banking_Trojan {
    strings: $a = "banking" $b = "mobile_banking" $c = "hesap_cal" $d = "trojan_bank"
    condition: 2 of them
}

rule Android_Root_Exploit {
    strings: $a = "root" $b = "exploit" $c = "su" $d = "superuser"
    condition: 2 of them
}

rule Android_Backdoor {
    strings: $a = "backdoor" $b = "reverse_shell" $c = "remote_access" $d = "ardakapi"
    condition: 2 of them
}

rule Android_Spyware {
    strings: $a = "spyware" $b = "casus" $c = "izleme" $d = "monitor"
    condition: 2 of them
}

rule Android_Adware {
    strings: $a = "adware" $b = "reklam" $c = "popup" $d = "fullscreen_ad"
    condition: 2 of them
}

rule Android_Clicker {
    strings: $a = "clicker" $b = "otomatik_tikla" $c = "ad_click" $d = "fraud"
    condition: 2 of them
}

rule Android_Screen_Recorder {
    strings: $a = "screen_record" $b = "ekran_kayit" $c = "capture_display" $d = "screen_capture"
    condition: 2 of them
}

rule Android_Clipboard_Stealer {
    strings: $a = "clipboard" $b = "panoya" $c = "copy_text" $d = "clip_steal"
    condition: 2 of them
}

rule Android_Notification_Spy {
    strings: $a = "notification" $b = "bildirim" $c = "notification_listener" $d = "read_notif"
    condition: 2 of them
}

rule Android_Call_Recorder {
    strings: $a = "call_record" $b = "arama_kayit" $c = "phone_call" $d = "record_call"
    condition: 2 of them
}

rule Android_SMS_Interceptor {
    strings: $a = "sms_intercept" $b = "mesaj_yakala" $c = "sms_block" $d = "intercept"
    condition: 2 of them
}

rule Android_Accessibility_Abuse {
    strings: $a = "ACCESSIBILITY" $b = "erbisim" $c = "auto_click" $d = "service_abuse"
    condition: 2 of them
}

rule Android_Overlay_Attack {
    strings: $a = "overlay" $b = "kaplama" $c = "surface_view" $d = "window_attack"
    condition: 2 of them
}

rule Android_WhatsApp_Stealer {
    strings: $a = "whatsapp" $b = "com.whatsapp" $c = "whatsapp_steal" $d = "whatsapp_db"
    condition: 2 of them
}

rule Android_Telegram_Stealer {
    strings: $a = "telegram" $b = "org.telegram" $c = "telegram_steal" $d = "telegram_db"
    condition: 2 of them
}

rule Android_Facebook_Stealer {
    strings: $a = "facebook" $b = "com.facebook" $c = "fb_token" $d = "facebook_steal"
    condition: 2 of them
}

rule Android_Instagram_Stealer {
    strings: $a = "instagram" $b = "com.instagram" $c = "ig_token" $d = "instagram_steal"
    condition: 2 of them
}

rule Android_Token_Stealer {
    strings: $a = "token" $b = "jwt" $c = "auth_token" $d = "session"
    condition: 2 of them
}

rule Android_Account_Hijack {
    strings: $a = "account" $b = "hesap" $c = "hijack" $d = "çal"
    condition: 2 of them
}

rule Android_File_Encryptor {
    strings: $a = "encrypt_file" $b = "dosya_sifrele" $c = ".encrypted" $d = "crypto"
    condition: 2 of them
}

rule Android_SDCard_Wiper {
    strings: $a = "sdcard" $b = "wipe" $c = "sil" $d = "delete_all"
    condition: 2 of them
}

rule Android_Bootkit {
    strings: $a = "boot" $b = "init" $c = "boot_completed" $d = "auto_start"
    condition: 2 of them
}

rule Android_Persistence {
    strings: $a = "persist" $b = "kalıcı" $c = "reboot" $d = "startup"
    condition: 2 of them
}

rule Android_Dropper {
    strings: $a = "dropper" $b = "indir" $c = "download" $d = "install_apk"
    condition: 2 of them
}

rule Android_Loader {
    strings: $a = "loader" $b = "dex" $c = "class_load" $d = "dynamic_load"
    condition: 2 of them
}

rule Android_Reflection_Attack {
    strings: $a = "reflection" $b = "invoke" $c = "method_call" $d = "hidden_api"
    condition: 2 of them
}

rule Android_Native_Code {
    strings: $a = ".so" $b = "native" $c = "jni" $d = "cpp"
    condition: 2 of them
}

rule Android_Anti_Emulator {
    strings: $a = "emulator" $b = "genymotion" $c = "bluestack" $d = "virtual"
    condition: any of them
}

rule Android_Anti_Debug {
    strings: $a = "debug" $b = "ptrace" $c = "gdb" $d = "anti_debug"
    condition: 2 of them
}

rule Android_Obfuscation {
    strings: $a = "obfuscate" $b = "proguard" $c = "dexguard" $d = "encrypt_string"
    condition: 2 of them
}

rule Android_Proxy {
    strings: $a = "proxy" $b = "vpn" $c = "tor" $d = "anonym"
    condition: 2 of them
}

rule Android_Data_Exfil {
    strings: $a = "exfil" $b = "gönder" $c = "upload" $d = "http_post"
    condition: 2 of them
}

rule Android_C2_Server {
    strings: $a = "c2" $b = "command_control" $c = "callback" $d = "server"
    condition: 2 of them
}

rule Android_DGA {
    strings: $a = "dga" $b = "domain" $c = "generate" $d = "random_domain"
    condition: 2 of them
}

rule Android_Packet_Sniffer {
    strings: $a = "sniff" $b = "packet" $c = "network" $d = "capture"
    condition: 2 of them
}

rule Android_SSL_Pinning_Bypass {
    strings: $a = "ssl" $b = "pinning" $c = "bypass" $d = "certificate"
    condition: 2 of them
}

rule Android_WebView_Exploit {
    strings: $a = "webview" $b = "addjavascriptinterface" $c = "evaluatejavascript" $d = "remote_code"
    condition: 2 of them
}

rule Android_Intent_Spam {
    strings: $a = "intent" $b = "spam" $c = "broadcast" $d = "start_activity"
    condition: 2 of them
}

rule Android_Service_Abuse {
    strings: $a = "service" $b = "startservice" $c = "bindservice" $d = "foreground"
    condition: 2 of them
}

rule Android_Notification_Abuse {
    strings: $a = "notification" $b = "notify" $c = "show_notification" $d = "spam_notif"
    condition: 2 of them
}

rule Android_Battery_Drainer {
    strings: $a = "wakelock" $b = "battery" $c = "cpu" $d = "drain"
    condition: 2 of them
}

rule Android_Data_Leak {
    strings: $a = "leak" $b = "sızıntı" $c = "export" $d = "send_data"
    condition: 2 of them
}
rule Android_Accessibility_Hook {
    strings: $a = "accessibility_hook" $b = "gesture" $c = "perform_action" $d = "global_action"
    condition: 2 of them
}

rule Android_Media_Stealer {
    strings: $a = "media_steal" $b = "resim_cal" $c = "gallery" $d = "dcim"
    condition: 2 of them
}

rule Android_Document_Stealer {
    strings: $a = "document_steal" $b = "pdf_cal" $c = "doc_cal" $d = "file_steal"
    condition: 2 of them
}

rule Android_Database_Stealer {
    strings: $a = "database" $b = ".db" $c = "sqlite" $d = "db_steal"
    condition: 2 of them
}

rule Android_SharedPref_Stealer {
    strings: $a = "shared_pref" $b = "xml" $c = "preferences" $d = "pref_steal"
    condition: 2 of them
}

rule Android_Cookie_Stealer {
    strings: $a = "cookie_steal" $b = "webview_cookie" $c = "session_cookie" $d = "http_cookie"
    condition: 2 of them
}

rule Android_Browser_Hijack {
    strings: $a = "browser_hijack" $b = "default_browser" $c = "chrome" $d = "url_redirect"
    condition: 2 of them
}

rule Android_Search_Hijack {
    strings: $a = "search_hijack" $b = "default_search" $c = "google_search" $d = "query"
    condition: 2 of them
}

rule Android_Home_Hijack {
    strings: $a = "home_hijack" $b = "launcher" $c = "default_home" $d = "home_replace"
    condition: 2 of them
}

rule Android_LockScreen_Remove {
    strings: $a = "lockscreen" $b = "disable_lock" $c = "remove_password" $d = "clear_password"
    condition: 2 of them
}

rule Android_Admin_Privilege {
    strings: $a = "device_admin" $b = "admin_priv" $c = "lock_screen" $d = "force_lock"
    condition: 2 of them
}

rule Android_Factory_Reset {
    strings: $a = "factory_reset" $b = "wipe_data" $c = "master_clear" $d = "reset_phone"
    condition: 2 of them
}

rule Android_Sim_Changer {
    strings: $a = "sim_change" $b = "sim_swap" $c = "telephony" $d = "sim_card"
    condition: 2 of them
}

rule Android_IMEI_Stealer {
    strings: $a = "imei" $b = "device_id" $c = "phone_id" $d = "imei_steal"
    condition: 2 of them
}

rule Android_PhoneNumber_Stealer {
    strings: $a = "phone_number" $b = "tel_no" $c = "line1_number" $d = "num_steal"
    condition: 2 of them
}

rule Android_Network_Stealer {
    strings: $a = "network_info" $b = "wifi_info" $c = "ip_address" $d = "mac_address"
    condition: 2 of them
}

rule Android_Bluetooth_Spy {
    strings: $a = "bluetooth" $b = "bt_spy" $c = "discover" $d = "pair_device"
    condition: 2 of them
}

rule Android_NFC_Hijack {
    strings: $a = "nfc" $b = "near_field" $c = "tap_pay" $d = "nfc_hijack"
    condition: 2 of them
}

rule Android_USB_Spy {
    strings: $a = "usb" $b = "adb" $c = "usb_debug" $d = "device_attach"
    condition: 2 of them
}

rule Android_Hotspot_Spy {
    strings: $a = "hotspot" $b = "wifi_hotspot" $c = "tethering" $d = "ap_mode"
    condition: 2 of them
}

rule Android_VPN_Spy {
    strings: $a = "vpn" $b = "vpn_service" $c = "always_on_vpn" $d = "vpn_spy"
    condition: 2 of them
}

rule Android_DNS_Redirect {
    strings: $a = "dns_redirect" $b = "hosts_file" $c = "dns_change" $d = "nameserver"
    condition: 2 of them
}

rule Android_Proxy_Spy {
    strings: $a = "proxy_spy" $b = "http_proxy" $c = "proxy_config" $d = "traffic_redirect"
    condition: 2 of them
}

rule Android_SSH_Backdoor {
    strings: $a = "ssh" $b = "sshd" $c = "dropbear" $d = "ssh_backdoor"
    condition: 2 of them
}

rule Android_Telnet_Backdoor {
    strings: $a = "telnet" $b = "telnetd" $c = "busybox" $d = "telnet_backdoor"
    condition: 2 of them
}

rule Android_FTP_Spy {
    strings: $a = "ftp" $b = "ftpd" $c = "file_transfer" $d = "ftp_spy"
    condition: 2 of them
}

rule Android_HTTP_Server {
    strings: $a = "http_server" $b = "simple_server" $c = "port_8080" $d = "web_server"
    condition: 2 of them
}

rule Android_Socket_Server {
    strings: $a = "socket_server" $b = "port_listen" $c = "tcp_server" $d = "udp_server"
    condition: 2 of them
}

rule Android_Meterpreter {
    strings: $a = "meterpreter" $b = "metasploit" $c = "payload" $d = "stage"
    condition: 2 of them
}

rule Android_SpyNote {
    strings: $a = "spynote" $b = "spy_note" $c = "note_spy" $d = "spynote"
    condition: any of them
}

rule Android_Cerberus {
    strings: $a = "cerberus" $b = "cerber" $c = "banking_cerberus" $d = "cerberus_trojan"
    condition: any of them
}

rule Android_Anubis {
    strings: $a = "anubis" $b = "anubis_trojan" $c = "banking_anubis" $d = "anubis_spy"
    condition: any of them
}

rule Android_EventBot {
    strings: $a = "eventbot" $b = "event_bot" $c = "eventbot_trojan" $d = "event"
    condition: any of them
}

rule Android_BlackRock {
    strings: $a = "blackrock" $b = "black_rock" $c = "rock_trojan" $d = "blackrock"
    condition: any of them
}

rule Android_Xenomorph {
    strings: $a = "xenomorph" $b = "xeno" $c = "xenomorph_trojan" $d = "xeno_bank"
    condition: any of them
}

rule Android_Alien {
    strings: $a = "alien" $b = "alien_trojan" $c = "alien_bot" $d = "alien_spy"
    condition: any of them
}

rule Android_TeaBot {
    strings: $a = "teabot" $b = "tea_bot" $c = "teabot_trojan" $d = "tea_spy"
    condition: any of them
}

rule Android_Flubot {
    strings: $a = "flubot" $b = "flu_bot" $c = "flubot_trojan" $d = "flu_spy"
    condition: any of them
}

rule Android_Octo {
    strings: $a = "octo" $b = "octo_trojan" $c = "octo_bank" $d = "octo_spy"
    condition: any of them
}

rule Android_Hydra {
    strings: $a = "hydra" $b = "hydra_trojan" $c = "hydra_bank" $d = "hydra_spy"
    condition: any of them
}

rule Android_Medusa {
    strings: $a = "medusa" $b = "medusa_trojan" $c = "medusa_bank" $d = "medusa_spy"
    condition: any of them
}

rule Android_ERMAC {
    strings: $a = "ermac" $b = "ermac_trojan" $c = "ermac_bank" $d = "ermac_spy"
    condition: any of them
}

rule Android_LaplasBot {
    strings: $a = "laplas" $b = "laplas_bot" $c = "laplas_trojan" $d = "laplas"
    condition: any of them
}

rule Android_QR_Spy {
    strings: $a = "qr_code" $b = "qr_read" $c = "qrcode_spy" $d = "barcode_spy"
    condition: 2 of them
}

rule Android_Screenshot_Spy {
    strings: $a = "screenshot" $b = "screen_cap" $c = "take_screenshot" $d = "capture_display"
    condition: 2 of them
}

rule Android_AppList_Spy {
    strings: $a = "app_list" $b = "installed_app" $c = "package_info" $d = "app_steal"
    condition: 2 of them
}

rule Android_Running_Process_Spy {
    strings: $a = "running_process" $b = "get_running_tasks" $c = "activity_manager" $d = "proc_spy"
    condition: 2 of them
}

rule Android_Memory_Spy {
    strings: $a = "memory_info" $b = "proc_mem" $c = "memory_dump" $d = "mem_spy"
    condition: 2 of them
}

rule Android_CPU_Spy {
    strings: $a = "cpu_info" $b = "cpu_usage" $c = "processor" $d = "cpu_spy"
    condition: 2 of them
}

rule Android_Battery_Spy {
    strings: $a = "battery_info" $b = "battery_level" $c = "battery_status" $d = "bat_spy"
    condition: 2 of them
}

rule Android_Accessibility_Spy {
    strings: $a = "accessibility_spy" $b = "a11y_spy" $c = "screen_reader" $d = "talkback_spy"
    condition: 2 of them
}

rule Android_Notification_Listener {
    strings: $a = "notification_listener" $b = "notif_listen" $c = "read_notification" $d = "notif_spy"
    condition: 2 of them
}

rule Android_Usage_Stats {
    strings: $a = "usage_stats" $b = "app_usage" $c = "get_usage" $d = "usage_spy"
    condition: 2 of them
}

rule Android_Battery_Optimization {
    strings: $a = "battery_opt" $b = "ignore_battery" $c = "wakelock_keep" $d = "alarm_manager"
    condition: 2 of them
}

rule Android_JobScheduler_Abuse {
    strings: $a = "job_scheduler" $b = "periodic_task" $c = "background_job" $d = "job_spy"
    condition: 2 of them
}

rule Android_WorkManager_Abuse {
    strings: $a = "work_manager" $b = "periodic_work" $c = "background_work" $d = "work_spy"
    condition: 2 of them
}

rule Android_Alarm_Abuse {
    strings: $a = "alarm_abuse" $b = "set_alarm" $c = "repeat_alarm" $d = "alarm_spy"
    condition: 2 of them
}

rule Android_Timer_Abuse {
    strings: $a = "timer_abuse" $b = "set_timer" $c = "countdown" $d = "delay_task"
    condition: 2 of them
}

rule Android_Handler_Abuse {
    strings: $a = "handler_abuse" $b = "post_delayed" $c = "looper" $d = "message_queue"
    condition: 2 of them
}

rule Android_Thread_Abuse {
    strings: $a = "thread_abuse" $b = "thread_pool" $c = "executor" $d = "runnable"
    condition: 2 of them
}

rule Android_Coroutine_Abuse {
    strings: $a = "coroutine" $b = "kotlin_coroutine" $c = "suspend" $d = "launch_async"
    condition: 2 of them
}

rule Android_RxJava_Abuse {
    strings: $a = "rxjava" $b = "rxandroid" $c = "observable" $d = "subscriber"
    condition: 2 of them
}

rule Android_LiveData_Abuse {
    strings: $a = "livedata" $b = "observe" $c = "viewmodel" $d = "data_spy"
    condition: 2 of them
}

rule Android_Flow_Abuse {
    strings: $a = "kotlin_flow" $b = "stateflow" $c = "sharedflow" $d = "collect_flow"
    condition: 2 of them
}

rule Android_Channel_Abuse {
    strings: $a = "channel_abuse" $b = "send_channel" $c = "receive_channel" $d = "channel_spy"
    condition: 2 of them
}

rule Android_Broadcast_Spy {
    strings: $a = "broadcast_spy" $b = "send_broadcast" $c = "receiver" $d = "broadcast_listen"
    condition: 2 of them
}

rule Android_LocalBroadcast_Spy {
    strings: $a = "local_broadcast" $b = "localreceiver" $c = "local_listen" $d = "local_spy"
    condition: 2 of them
}

rule Android_ContentObserver_Spy {
    strings: $a = "content_observer" $b = "observe_content" $c = "uri_observer" $d = "observer_spy"
    condition: 2 of them
}

rule Android_DatabaseObserver_Spy {
    strings: $a = "db_observer" $b = "sqlite_observer" $c = "data_change" $d = "db_spy"
    condition: 2 of them
}

rule Android_FileObserver_Spy {
    strings: $a = "file_observer" $b = "watch_file" $c = "inotify" $d = "file_change"
    condition: 2 of them
}

rule Android_MediaObserver_Spy {
    strings: $a = "media_observer" $b = "media_change" $c = "gallery_change" $d = "media_spy"
    condition: 2 of them
}

rule Android_ClipboardObserver_Spy {
    strings: $a = "clipboard_observer" $b = "primary_clip" $c = "clip_change" $d = "clip_spy"
    condition: 2 of them
}

rule Android_InputObserver_Spy {
    strings: $a = "input_observer" $b = "keyboard_observer" $c = "input_change" $d = "input_spy"
    condition: 2 of them
}

rule Android_SensorObserver_Spy {
    strings: $a = "sensor_observer" $b = "accelerometer" $c = "gyroscope" $d = "sensor_spy"
    condition: 2 of them
}

rule Android_LocationObserver_Spy {
    strings: $a = "location_observer" $b = "gps_change" $c = "location_update" $d = "loc_spy"
    condition: 2 of them
}

rule Android_NetworkObserver_Spy {
    strings: $a = "network_observer" $b = "wifi_change" $c = "connectivity" $d = "net_spy"
    condition: 2 of them
}

rule Android_BatteryObserver_Spy {
    strings: $a = "battery_observer" $b = "power_connect" $c = "battery_level" $d = "bat_spy"
    condition: 2 of them
}

rule Android_PhoneState_Spy {
    strings: $a = "phone_state" $b = "call_state" $c = "telephony_listen" $d = "phone_spy"
    condition: 2 of them
}

rule Android_SignalStrength_Spy {
    strings: $a = "signal_strength" $b = "cell_signal" $c = "network_signal" $d = "signal_spy"
    condition: 2 of them
}

rule Android_DataRoaming_Spy {
    strings: $a = "data_roaming" $b = "roaming_state" $c = "mobile_data" $d = "roam_spy"
    condition: 2 of them
}

rule Android_AirplaneMode_Spy {
    strings: $a = "airplane_mode" $b = "flight_mode" $c = "airplane_change" $d = "flight_spy"
    condition: 2 of them
}

rule Android_ScreenState_Spy {
    strings: $a = "screen_state" $b = "screen_on" $c = "screen_off" $d = "screen_spy"
    condition: 2 of them
}

rule Android_Keyguard_Spy {
    strings: $a = "keyguard" $b = "lock_screen" $c = "secure_lock" $d = "keyguard_spy"
    condition: 2 of them
}

rule Android_PowerSave_Spy {
    strings: $a = "power_save" $b = "battery_saver" $c = "power_mode" $d = "power_spy"
    condition: 2 of them
}

rule Android_Doze_Spy {
    strings: $a = "doze_mode" $b = "idle_mode" $c = "standby" $d = "doze_spy"
    condition: 2 of them
}

rule Android_AppStandby_Spy {
    strings: $a = "app_standby" $b = "standby_bucket" $c = "app_idle" $d = "standby_spy"
    condition: 2 of them
}

rule Android_Restricted_App {
    strings: $a = "restricted_app" $b = "hidden_app" $c = "system_hide" $d = "stealth_app"
    condition: 2 of them
}

rule Android_Clone_App {
    strings: $a = "clone_app" $b = "app_cloner" $c = "dual_app" $d = "parallel_space"
    condition: 2 of them
}

rule Android_Virtual_App {
    strings: $a = "virtual_app" $b = "virtual_space" $c = "sandbox" $d = "vmos"
    condition: 2 of them
}

rule Android_Emulator_Detect {
    strings: $a = "detect_emulator" $b = "check_emulator" $c = "is_emulator" $d = "emu_detect"
    condition: 2 of them
}

rule Android_Root_Detect {
    strings: $a = "detect_root" $b = "check_root" $c = "is_rooted" $d = "root_check"
    condition: 2 of them
}

rule Android_Debug_Detect {
    strings: $a = "detect_debug" $b = "is_debug" $c = "debug_check" $d = "debugger"
    condition: 2 of them
}

rule Android_Hook_Detect {
    strings: $a = "detect_hook" $b = "xposed" $c = "frida" $d = "substrate"
    condition: 2 of them
}

rule Android_Inject_Detect {
    strings: $a = "detect_inject" $b = "code_inject" $c = "library_inject" $d = "inject_check"
    condition: 2 of them
}

rule Android_Repackage_Detect {
    strings: $a = "repackage" $b = "repack" $c = "signature_check" $d = "checksum_verify"
    condition: 2 of them
}

rule Android_Tamper_Detect {
    strings: $a = "tamper_detect" $b = "integrity_check" $c = "hash_verify" $d = "tamper"
    condition: 2 of them
}

rule Android_Cert_Check {
    strings: $a = "cert_check" $b = "signature_verify" $c = "certificate_pin" $d = "cert_verify"
    condition: 2 of them
}

rule Android_Proguard_Check {
    strings: $a = "proguard" $b = "obfuscated" $c = "mapping" $d = "proguard_check"
    condition: 2 of them
}

rule Android_String_Encrypt {
    strings: $a = "string_encrypt" $b = "decrypt_string" $c = "encoded_string" $d = "encrypt_func"
    condition: 2 of them
}

rule Android_Resource_Encrypt {
    strings: $a = "resource_encrypt" $b = "asset_encrypt" $c = "raw_encrypt" $d = "res_encrypt"
    condition: 2 of them
}

rule Android_Dex_Protect {
    strings: $a = "dex_protect" $b = "dex_guard" $c = "dex_encrypt" $d = "protect_dex"
    condition: 2 of them
}

rule Android_So_Protect {
    strings: $a = "so_protect" $b = "lib_encrypt" $c = "native_protect" $d = "so_guard"
    condition: 2 of them
}

rule Android_APK_Protect {
    strings: $a = "apk_protect" $b = "apk_guard" $c = "apk_encrypt" $d = "protect_apk"
    condition: 2 of them
}

rule Android_Anti_AV {
    strings: $a = "anti_av" $b = "antivirus_kill" $c = "av_bypass" $d = "anti_virus"
    condition: 2 of them
}

rule Android_Anti_Firewall {
    strings: $a = "anti_firewall" $b = "firewall_bypass" $c = "block_firewall" $d = "no_firewall"
    condition: 2 of them
}

rule Android_Anti_Proxy {
    strings: $a = "anti_proxy" $b = "proxy_bypass" $c = "no_proxy" $d = "proxy_kill"
    condition: 2 of them
}

rule Android_Anti_VPN {
    strings: $a = "anti_vpn" $b = "vpn_bypass" $c = "no_vpn" $d = "vpn_kill"
    condition: 2 of them
}

rule Android_Anti_Tor {
    strings: $a = "anti_tor" $b = "tor_bypass" $c = "no_tor" $d = "tor_kill"
    condition: 2 of them
}

rule Android_Network_Bypass {
    strings: $a = "network_bypass" $b = "restrict_network" $c = "bypass_firewall" $d = "net_escape"
    condition: 2 of them
}

rule Android_SSL_Bypass {
    strings: $a = "ssl_bypass" $b = "https_bypass" $c = "ignore_ssl" $d = "no_ssl"
    condition: 2 of them
}

rule Android_Https_Bypass {
    strings: $a = "https_bypass" $b = "trust_all" $c = "hostname_verify" $d = "https_ignore"
    condition: 2 of them
}

rule Android_Cert_Bypass {
    strings: $a = "cert_bypass" $b = "ignore_cert" $c = "trust_manager" $d = "cert_ignore"
    condition: 2 of them
}

rule Android_Pin_Bypass {
    strings: $a = "pin_bypass" $b = "lock_bypass" $c = "skip_lock" $d = "no_pin"
    condition: 2 of them
}

rule Android_Pattern_Bypass {
    strings: $a = "pattern_bypass" $b = "unlock_pattern" $c = "skip_pattern" $d = "no_pattern"
    condition: 2 of them
}

rule Android_Fingerprint_Bypass {
    strings: $a = "finger_bypass" $b = "fp_bypass" $c = "biometric_bypass" $d = "no_finger"
    condition: 2 of them
}

rule Android_Face_Bypass {
    strings: $a = "face_bypass" $b = "face_unlock" $c = "biometric_face" $d = "no_face"
    condition: 2 of them
}

rule Android_Iris_Bypass {
    strings: $a = "iris_bypass" $b = "iris_unlock" $c = "biometric_iris" $d = "no_iris"
    condition: 2 of them
}

rule Android_Voice_Bypass {
    strings: $a = "voice_bypass" $b = "voice_unlock" $c = "voice_match" $d = "no_voice"
    condition: 2 of them
}

rule Android_MFA_Bypass {
    strings: $a = "mfa_bypass" $b = "2fa_bypass" $c = "otp_bypass" $d = "token_bypass"
    condition: 2 of them
}

rule Android_SMS_2FA_Bypass {
    strings: $a = "sms_2fa" $b = "otp_read" $c = "sms_otp" $d = "2fa_sms"
    condition: 2 of them
}

rule Android_Email_2FA_Bypass {
    strings: $a = "email_2fa" $b = "email_otp" $c = "read_email" $d = "2fa_email"
    condition: 2 of them
}

rule Android_GoogleAuth_Bypass {
    strings: $a = "google_auth" $b = "gauth" $c = "authenticator" $d = "google_2fa"
    condition: 2 of them
}

rule Android_WhatsApp_2FA_Bypass {
    strings: $a = "wa_2fa" $b = "whatsapp_2fa" $c = "wa_otp" $d = "whatsapp_otp"
    condition: 2 of them
}

rule Android_Telegram_2FA_Bypass {
    strings: $a = "tg_2fa" $b = "telegram_2fa" $c = "tg_otp" $d = "telegram_otp"
    condition: 2 of them
}

rule Android_Signal_2FA_Bypass {
    strings: $a = "signal_2fa" $b = "signal_otp" $c = "signal_auth" $d = "signal_bypass"
    condition: 2 of them
}

rule Android_Discord_2FA_Bypass {
    strings: $a = "discord_2fa" $b = "dc_otp" $c = "discord_auth" $d = "discord_bypass"
    condition: 2 of them
}

rule Android_Twitter_2FA_Bypass {
    strings: $a = "twitter_2fa" $b = "tw_otp" $c = "twitter_auth" $d = "twitter_bypass"
    condition: 2 of them
}

rule Android_Facebook_2FA_Bypass {
    strings: $a = "fb_2fa" $b = "facebook_2fa" $c = "fb_otp" $d = "facebook_otp"
    condition: 2 of them
}

rule Android_Instagram_2FA_Bypass {
    strings: $a = "ig_2fa" $b = "instagram_2fa" $c = "ig_otp" $d = "instagram_otp"
    condition: 2 of them
}

rule Android_LinkedIn_2FA_Bypass {
    strings: $a = "li_2fa" $b = "linkedin_2fa" $c = "li_otp" $d = "linkedin_otp"
    condition: 2 of them
}

rule Android_Snapchat_2FA_Bypass {
    strings: $a = "snap_2fa" $b = "snapchat_2fa" $c = "snap_otp" $d = "snapchat_otp"
    condition: 2 of them
}

rule Android_Tinder_2FA_Bypass {
    strings: $a = "tinder_2fa" $b = "tinder_auth" $c = "tinder_otp" $d = "tinder_bypass"
    condition: 2 of them
}

rule Android_Bumble_2FA_Bypass {
    strings: $a = "bumble_2fa" $b = "bumble_auth" $c = "bumble_otp" $d = "bumble_bypass"
    condition: 2 of them
}

rule Android_Uber_2FA_Bypass {
    strings: $a = "uber_2fa" $b = "uber_auth" $c = "uber_otp" $d = "uber_bypass"
    condition: 2 of them
}

rule Android_PayPal_2FA_Bypass {
    strings: $a = "paypal_2fa" $b = "paypal_auth" $c = "paypal_otp" $d = "paypal_bypass"
    condition: 2 of them
}

rule Android_Amazon_2FA_Bypass {
    strings: $a = "amazon_2fa" $b = "amazon_auth" $c = "amazon_otp" $d = "amazon_bypass"
    condition: 2 of them
}

rule Android_Netflix_2FA_Bypass {
    strings: $a = "netflix_2fa" $b = "netflix_auth" $c = "netflix_otp" $d = "netflix_bypass"
    condition: 2 of them
}

rule Android_Spotify_2FA_Bypass {
    strings: $a = "spotify_2fa" $b = "spotify_auth" $c = "spotify_otp" $d = "spotify_bypass"
    condition: 2 of them
}

rule Android_Apple_2FA_Bypass {
    strings: $a = "apple_2fa" $b = "apple_auth" $c = "apple_otp" $d = "apple_bypass"
    condition: 2 of them
}

rule Android_Microsoft_2FA_Bypass {
    strings: $a = "microsoft_2fa" $b = "ms_auth" $c = "ms_otp" $d = "ms_bypass"
    condition: 2 of them
}

rule Android_Google_2FA_Bypass {
    strings: $a = "google_2fa" $b = "google_auth" $c = "g_otp" $d = "google_bypass"
    condition: 2 of them
}

rule Android_Yahoo_2FA_Bypass {
    strings: $a = "yahoo_2fa" $b = "yahoo_auth" $c = "yahoo_otp" $d = "yahoo_bypass"
    condition: 2 of them
}

rule Android_Outlook_2FA_Bypass {
    strings: $a = "outlook_2fa" $b = "outlook_auth" $c = "outlook_otp" $d = "outlook_bypass"
    condition: 2 of them
}

rule Android_Gmail_2FA_Bypass {
    strings: $a = "gmail_2fa" $b = "gmail_auth" $c = "gmail_otp" $d = "gmail_bypass"
    condition: 2 of them
}

rule Android_Proton_2FA_Bypass {
    strings: $a = "proton_2fa" $b = "proton_auth" $c = "proton_otp" $d = "proton_bypass"
    condition: 2 of them
}

rule Android_Tutanota_2FA_Bypass {
    strings: $a = "tutanota_2fa" $b = "tuta_auth" $c = "tuta_otp" $d = "tuta_bypass"
    condition: 2 of them
}

rule Android_Coinbase_2FA_Bypass {
    strings: $a = "coinbase_2fa" $b = "coinbase_auth" $c = "cb_otp" $d = "coinbase_bypass"
    condition: 2 of them
}

rule Android_Binance_2FA_Bypass {
    strings: $a = "binance_2fa" $b = "binance_auth" $c = "bn_otp" $d = "binance_bypass"
    condition: 2 of them
}

rule Android_Kraken_2FA_Bypass {
    strings: $a = "kraken_2fa" $b = "kraken_auth" $c = "kr_otp" $d = "kraken_bypass"
    condition: 2 of them
}

rule Android_Crypto_2FA_Bypass {
    strings: $a = "crypto_2fa" $b = "wallet_auth" $c = "crypto_otp" $d = "crypto_bypass"
    condition: 2 of them
}

rule Android_Wallet_Stealer {
    strings: $a = "wallet_steal" $b = "crypto_wallet" $c = "seed_phrase" $d = "private_key"
    condition: 2 of them
}

rule Android_Bitcoin_Stealer {
    strings: $a = "bitcoin_steal" $b = "btc_wallet" $c = "btc_key" $d = "bitcoin_private"
    condition: 2 of them
}

rule Android_Ethereum_Stealer {
    strings: $a = "eth_steal" $b = "ethereum_wallet" $c = "eth_key" $d = "ethereum_private"
    condition: 2 of them
}

rule Android_Metamask_Stealer {
    strings: $a = "metamask" $b = "metamask_steal" $c = "wallet_connect" $d = "mm_steal"
    condition: 2 of them
}

rule Android_TrustWallet_Stealer {
    strings: $a = "trust_wallet" $b = "trust_steal" $c = "tw_steal" $d = "trust_private"
    condition: 2 of them
}

rule Android_Coinbase_Wallet {
    strings: $a = "coinbase_wallet" $b = "cb_wallet" $c = "coinbase_steal" $d = "cb_steal"
    condition: 2 of them
}

rule Android_Binance_Wallet {
    strings: $a = "binance_wallet" $b = "bnb_wallet" $c = "binance_steal" $d = "bnb_steal"
    condition: 2 of them
}

rule Android_Kucoin_Wallet {
    strings: $a = "kucoin_wallet" $b = "kucoin_steal" $c = "kc_wallet" $d = "kc_steal"
    condition: 2 of them
}

rule Android_Telegram_Wallet {
    strings: $a = "telegram_wallet" $b = "tg_wallet" $c = "ton_wallet" $d = "tg_steal"
    condition: 2 of them
}

rule Android_WhatsApp_Wallet {
    strings: $a = "wa_wallet" $b = "whatsapp_wallet" $c = "wa_pay" $d = "wa_steal"
    condition: 2 of them
}

rule Android_Gpay_Stealer {
    strings: $a = "gpay" $b = "google_pay" $c = "gpay_steal" $d = "googlepay_steal"
    condition: 2 of them
}

rule Android_ApplePay_Stealer {
    strings: $a = "apple_pay" $b = "applepay" $c = "apay_steal" $d = "applepay_steal"
    condition: 2 of them
}

rule Android_SamsungPay_Stealer {
    strings: $a = "samsung_pay" $b = "samsungpay" $c = "spay_steal" $d = "samsung_steal"
    condition: 2 of them
}

rule Android_Paytm_Stealer {
    strings: $a = "paytm" $b = "paytm_steal" $c = "paytm_wallet" $d = "paytm_pay"
    condition: 2 of them
}

rule Android_PhonePe_Stealer {
    strings: $a = "phonepe" $b = "phonepe_steal" $c = "phonepe_wallet" $d = "phonepe_pay"
    condition: 2 of them
}

rule Android_GooglePay_India {
    strings: $a = "googlepay_india" $b = "gpay_india" $c = "tez" $d = "google_tez"
    condition: 2 of them
}

rule Android_UPI_Stealer {
    strings: $a = "upi_steal" $b = "unified_payment" $c = "upi_pin" $d = "upi_pay"
    condition: 2 of them
}

rule Android_BHIM_Stealer {
    strings: $a = "bhim" $b = "bhim_steal" $c = "bhim_upi" $d = "bhim_pay"
    condition: 2 of them
}

rule Android_QR_Pay_Stealer {
    strings: $a = "qr_pay" $b = "qrcode_pay" $c = "qr_steal" $d = "scan_pay"
    condition: 2 of them
}

rule Android_NFC_Pay_Stealer {
    strings: $a = "nfc_pay" $b = "tap_pay" $c = "nfc_steal" $d = "contactless"
    condition: 2 of them
}

rule Android_CreditCard_Swipe {
    strings: $a = "card_swipe" $b = "magstripe" $c = "credit_read" $d = "card_reader"
    condition: 2 of them
}

rule Android_CVV_Stealer {
    strings: $a = "cvv_steal" $b = "card_cvv" $c = "security_code" $d = "cvv_read"
    condition: 2 of them
}

rule Android_Card_Expiry {
    strings: $a = "card_expiry" $b = "exp_date" $c = "valid_thru" $d = "expiry_steal"
    condition: 2 of them
}

rule Android_Card_Name {
    strings: $a = "card_name" $b = "cardholder" $c = "name_on_card" $d = "card_owner"
    condition: 2 of them
}

rule Android_Full_Card_Stealer {
    strings: $a = "full_card" $b = "card_dump" $c = "credit_full" $d = "card_clone"
    condition: 2 of them
}

rule Android_PayPal_Stealer {
    strings: $a = "paypal_steal" $b = "paypal_login" $c = "paypal_pass" $d = "pp_steal"
    condition: 2 of them
}

rule Android_Stripe_Stealer {
    strings: $a = "stripe_steal" $b = "stripe_key" $c = "stripe_token" $d = "stripe_api"
    condition: 2 of them
}

rule Android_Razorpay_Stealer {
    strings: $a = "razorpay" $b = "razor_steal" $c = "razor_key" $d = "razor_api"
    condition: 2 of them
}

rule Android_Instamojo_Stealer {
    strings: $a = "instamojo" $b = "imojo_steal" $c = "instamojo_key" $d = "imojo_api"
    condition: 2 of them
}

rule Android_CashApp_Stealer {
    strings: $a = "cashapp" $b = "cash_app" $c = "cash_steal" $d = "ca_steal"
    condition: 2 of them
}

rule Android_Venmo_Stealer {
    strings: $a = "venmo" $b = "venmo_steal" $c = "venmo_pay" $d = "vm_steal"
    condition: 2 of them
}

rule Android_Zelle_Stealer {
    strings: $a = "zelle" $b = "zelle_steal" $c = "zelle_pay" $d = "zl_steal"
    condition: 2 of them
}

rule Android_Alipay_Stealer {
    strings: $a = "alipay" $b = "ali_pay" $c = "alipay_steal" $d = "ali_steal"
    condition: 2 of them
}

rule Android_WeChat_Pay {
    strings: $a = "wechat_pay" $b = "weixin_pay" $c = "wx_pay" $d = "wechat_steal"
    condition: 2 of them
}

rule Android_Line_Pay {
    strings: $a = "line_pay" $b = "linepay" $c = "line_steal" $d = "lp_steal"
    condition: 2 of them
}

rule Android_Kakao_Pay {
    strings: $a = "kakao_pay" $b = "kakaopay" $c = "kakao_steal" $d = "kp_steal"
    condition: 2 of them
}

rule Android_Rpay_Stealer {
    strings: $a = "rpay" $b = "r_pay" $c = "rpay_steal" $d = "rpay_wallet"
    condition: 2 of them
}

rule Android_Oxxo_Stealer {
    strings: $a = "oxxo" $b = "oxxo_pay" $c = "oxxo_steal" $d = "oxxo_wallet"
    condition: 2 of them
}

rule Android_MercadoPago {
    strings: $a = "mercadopago" $b = "mpago" $c = "mercad_steal" $d = "mp_steal"
    condition: 2 of them
}

rule Android_PicPay_Stealer {
    strings: $a = "picpay" $b = "pic_pay" $c = "picpay_steal" $d = "pc_steal"
    condition: 2 of them
}

rule Android_Nubank_Stealer {
    strings: $a = "nubank" $b = "nu_bank" $c = "nubank_steal" $d = "nu_steal"
    condition: 2 of them
}

rule Android_Inter_Stealer {
    strings: $a = "inter_bank" $b = "interbank" $c = "inter_steal" $d = "it_steal"
    condition: 2 of them
}

rule Android_C6_Stealer {
    strings: $a = "c6_bank" $b = "c6bank" $c = "c6_steal" $d = "c6_stealer"
    condition: 2 of them
}

rule Android_Neon_Stealer {
    strings: $a = "neon_bank" $b = "neonbank" $c = "neon_steal" $d = "neon_stealer"
    condition: 2 of them
}

rule Android_N26_Stealer {
    strings: $a = "n26_bank" $b = "n26bank" $c = "n26_steal" $d = "n26_stealer"
    condition: 2 of them
}

rule Android_Revolut_Stealer {
    strings: $a = "revolut" $b = "revolut_bank" $c = "revolut_steal" $d = "rev_steal"
    condition: 2 of them
}

rule Android_Monzo_Stealer {
    strings: $a = "monzo" $b = "monzo_bank" $c = "monzo_steal" $d = "mz_steal"
    condition: 2 of them
}

rule Android_Starling_Stealer {
    strings: $a = "starling" $b = "starling_bank" $c = "starling_steal" $d = "st_steal"
    condition: 2 of them
}

rule Android_Chime_Stealer {
    strings: $a = "chime" $b = "chime_bank" $c = "chime_steal" $d = "ch_steal"
    condition: 2 of them
}

rule Android_Varo_Stealer {
    strings: $a = "varo" $b = "varo_bank" $c = "varo_steal" $d = "vr_steal"
    condition: 2 of them
}

rule Android_Key_Extractor {
    strings: $a = "extract_key" $b = "key_extract" $c = "private_key_get" $d = "rsa_key_steal"
    condition: 2 of them
}

rule Android_API_Hijack {
    strings: $a = "api_hijack" $b = "hook_api" $c = "intercept_api" $d = "api_redirect"
    condition: 2 of them
}

rule Android_DeepLink_Attack {
    strings: $a = "deeplink" $b = "app_link" $c = "intent_uri" $d = "link_attack"
    condition: 2 of them
}

rule Android_CustomTabs_Spy {
    strings: $a = "custom_tabs" $b = "chrome_tabs" $c = "browser_tab" $d = "tab_spy"
    condition: 2 of them
}

rule Android_WebView_Spy {
    strings: $a = "webview_spy" $b = "inject_web" $c = "web_script" $d = "webview_inject"
    condition: 2 of them
}

rule Android_JS_Inject {
    strings: $a = "javascript_inject" $b = "inject_js" $c = "eval_js" $d = "js_code"
    condition: 2 of them
}

rule Android_HTML_Inject {
    strings: $a = "html_inject" $b = "inject_html" $c = "dom_inject" $d = "html_code"
    condition: 2 of them
}

rule Android_CSS_Inject {
    strings: $a = "css_inject" $b = "style_inject" $c = "inject_css" $d = "css_code"
    condition: 2 of them
}

rule Android_XSS_Inject {
    strings: $a = "xss_inject" $b = "cross_site" $c = "script_inject" $d = "xss_payload"
    condition: 2 of them
}

rule Android_IFrame_Inject {
    strings: $a = "iframe_inject" $b = "frame_inject" $c = "inject_frame" $d = "iframe_code"
    condition: 2 of them
}

rule Android_Form_Grabber {
    strings: $a = "form_grab" $b = "grab_form" $c = "form_steal" $d = "input_grab"
    condition: 2 of them
}

rule Android_Input_Hijack {
    strings: $a = "input_hijack" $b = "hijack_input" $c = "input_steal" $d = "edittext_hijack"
    condition: 2 of them
}

rule Android_Toast_Spy {
    strings: $a = "toast_spy" $b = "fake_toast" $c = "toast_inject" $d = "toast_hijack"
    condition: 2 of them
}

rule Android_Dialog_Spy {
    strings: $a = "dialog_spy" $b = "fake_dialog" $c = "dialog_hijack" $d = "dialog_inject"
    condition: 2 of them
}

rule Android_Popup_Spy {
    strings: $a = "popup_spy" $b = "fake_popup" $c = "popup_hijack" $d = "popup_inject"
    condition: 2 of them
}

rule Android_Alert_Spy {
    strings: $a = "alert_spy" $b = "fake_alert" $c = "alert_hijack" $d = "alert_inject"
    condition: 2 of them
}

rule Android_Snackbar_Spy {
    strings: $a = "snackbar_spy" $b = "fake_snackbar" $c = "snackbar_hijack" $d = "snackbar_inject"
    condition: 2 of them
}

rule Android_Notification_Spam {
    strings: $a = "notif_spam" $b = "spam_notification" $c = "fake_notif" $d = "notif_flood"
    condition: 2 of them
}

rule Android_Ad_Spam {
    strings: $a = "ad_spam" $b = "spam_ad" $c = "fake_ad" $d = "ad_flood"
    condition: 2 of them
}

rule Android_Popup_Spam {
    strings: $a = "popup_spam" $b = "spam_popup" $c = "fake_popup" $d = "popup_flood"
    condition: 2 of them
}

rule Android_Redirect_Spam {
    strings: $a = "redirect_spam" $b = "spam_redirect" $c = "url_redirect" $d = "redirect_loop"
    condition: 2 of them
}

rule Android_App_Redirect {
    strings: $a = "app_redirect" $b = "redirect_app" $c = "open_app" $d = "start_app"
    condition: 2 of them
}

rule Android_PlayStore_Redirect {
    strings: $a = "play_redirect" $b = "market_redirect" $c = "googleplay_redirect" $d = "store_redirect"
    condition: 2 of them
}

rule Android_Download_Redirect {
    strings: $a = "download_redirect" $b = "redirect_download" $c = "auto_download" $d = "force_download"
    condition: 2 of them
}

rule Android_Apk_Dropper {
    strings: $a = "apk_drop" $b = "drop_apk" $c = "install_apk" $d = "silent_install"
    condition: 2 of them
}

rule Android_Apk_Loader {
    strings: $a = "apk_load" $b = "load_apk" $c = "dynamic_load" $d = "dex_load"
    condition: 2 of them
}

rule Android_Apk_Updater {
    strings: $a = "apk_update" $b = "update_apk" $c = "auto_update" $d = "force_update"
    condition: 2 of them
}

rule Android_Apk_Replacer {
    strings: $a = "apk_replace" $b = "replace_apk" $c = "overwrite_apk" $d = "apk_swap"
    condition: 2 of them
}

rule Android_Package_Spy {
    strings: $a = "package_spy" $b = "get_package" $c = "package_info" $d = "pkg_steal"
    condition: 2 of them
}

rule Android_App_Uninstaller {
    strings: $a = "uninstall_app" $b = "remove_app" $c = "delete_app" $d = "app_uninstall"
    condition: 2 of them
}

rule Android_App_Killer {
    strings: $a = "kill_app" $b = "force_stop" $c = "app_kill" $d = "process_kill"
    condition: 2 of them
}

rule Android_App_Freezer {
    strings: $a = "freeze_app" $b = "disable_app" $c = "app_freeze" $d = "suspend_app"
    condition: 2 of them
}

rule Android_Backup_Spy {
    strings: $a = "backup_spy" $b = "data_backup" $c = "backup_steal" $d = "backup_read"
    condition: 2 of them
}

rule Android_Restore_Spy {
    strings: $a = "restore_spy" $b = "data_restore" $c = "restore_steal" $d = "restore_write"
    condition: 2 of them
}

rule Android_Migrate_Spy {
    strings: $a = "migrate_spy" $b = "data_migrate" $c = "migration_steal" $d = "transfer_data"
    condition: 2 of them
}

rule Android_Share_Spy {
    strings: $a = "share_spy" $b = "data_share" $c = "share_steal" $d = "send_data"
    condition: 2 of them
}

rule Android_Export_Spy {
    strings: $a = "export_spy" $b = "data_export" $c = "export_steal" $d = "extract_data"
    condition: 2 of them
}

rule Android_Import_Spy {
    strings: $a = "import_spy" $b = "data_import" $c = "import_steal" $d = "inject_data"
    condition: 2 of them
}

rule Android_Sync_Spy {
    strings: $a = "sync_spy" $b = "data_sync" $c = "sync_steal" $d = "cloud_sync"
    condition: 2 of them
}

rule Android_Cloud_Spy {
    strings: $a = "cloud_spy" $b = "cloud_steal" $c = "drive_steal" $d = "dropbox_steal"
    condition: 2 of them
}

rule Android_Firebase_Spy {
    strings: $a = "firebase_spy" $b = "firebase_steal" $c = "fb_db" $d = "firebase_read"
    condition: 2 of them
}

rule Android_Realtime_Spy {
    strings: $a = "realtime_spy" $b = "rtdb_spy" $c = "realtime_steal" $d = "db_listen"
    condition: 2 of them
}

rule Android_Storage_Spy {
    strings: $a = "storage_spy" $b = "external_storage" $c = "internal_storage" $d = "storage_steal"
    condition: 2 of them
}

rule Android_Cache_Spy {
    strings: $a = "cache_spy" $b = "cache_steal" $c = "read_cache" $d = "cache_file"
    condition: 2 of them
}

rule Android_Temp_Spy {
    strings: $a = "temp_spy" $b = "temp_steal" $c = "read_temp" $d = "temp_file"
    condition: 2 of them
}

rule Android_Log_Spy {
    strings: $a = "log_spy" $b = "read_log" $c = "logcat_steal" $d = "system_log"
    condition: 2 of them
}

rule Android_Debug_Spy {
    strings: $a = "debug_spy" $b = "debug_steal" $c = "debug_info" $d = "debug_read"
    condition: 2 of them
}

rule Android_Trace_Spy {
    strings: $a = "trace_spy" $b = "trace_steal" $c = "method_trace" $d = "stack_trace"
    condition: 2 of them
}

rule Android_Profile_Spy {
    strings: $a = "profile_spy" $b = "profile_steal" $c = "user_profile" $d = "profile_data"
    condition: 2 of them
}

rule Android_Device_Spy {
    strings: $a = "device_spy" $b = "device_steal" $c = "device_info" $d = "device_data"
    condition: 2 of them
}

rule Android_VM_Detect {
    strings: $a = "virtual_machine" $b = "vm_detect" $c = "virtual_phone" $d = "sandbox_detect"
    condition: 2 of them
}

rule Android_Frida_Detect {
    strings: $a = "frida_detect" $b = "check_frida" $c = "frida_server" $d = "frida_agent"
    condition: 2 of them
}

rule Android_Xposed_Detect {
    strings: $a = "xposed_detect" $b = "check_xposed" $c = "xposed_bridge" $d = "xposed_module"
    condition: 2 of them
}

rule Android_Magisk_Detect {
    strings: $a = "magisk_detect" $b = "check_magisk" $c = "magisk_su" $d = "magisk_hide"
    condition: 2 of them
}

rule Android_Substrate_Detect {
    strings: $a = "substrate_detect" $b = "check_substrate" $c = "substrate_hook" $d = "cydia_substrate"
    condition: 2 of them
}

rule Android_LSPosed_Detect {
    strings: $a = "lsposed_detect" $b = "check_lsposed" $c = "lsposed_module" $d = "lsposed_hook"
    condition: 2 of them
}

rule Android_VirtualXposed {
    strings: $a = "virtual_xposed" $b = "vxposed" $c = "virtual_hook" $d = "vxposed_detect"
    condition: 2 of them
}

rule Android_Reflect_Detect {
    strings: $a = "reflect_detect" $b = "reflection_hook" $c = "method_reflect" $d = "detect_reflect"
    condition: 2 of them
}

rule Android_Hidden_Process {
    strings: $a = "hide_process" $b = "hidden_app" $c = "invisible_process" $d = "stealth_proc"
    condition: 2 of them
}

rule Android_Hidden_Service {
    strings: $a = "hide_service" $b = "hidden_service" $c = "invisible_service" $d = "stealth_svc"
    condition: 2 of them
}

rule Android_Hidden_Activity {
    strings: $a = "hide_activity" $b = "hidden_activity" $c = "no_icon" $d = "invisible_activity"
    condition: 2 of them
}

rule Android_Hidden_Receiver {
    strings: $a = "hide_receiver" $b = "hidden_receiver" $c = "invisible_receiver" $d = "stealth_recv"
    condition: 2 of them
}

rule Android_No_Icon_App {
    strings: $a = "no_icon" $b = "icon_hide" $c = "hide_icon" $d = "invisible_icon"
    condition: 2 of them
}

rule Android_Fake_Icon {
    strings: $a = "fake_icon" $b = "icon_fake" $c = "settings_icon" $d = "system_icon"
    condition: 2 of them
}

rule Android_Fake_Name {
    strings: $a = "fake_name" $b = "name_fake" $c = "system_app" $d = "android_system"
    condition: 2 of them
}

rule Android_Fake_Package {
    strings: $a = "fake_package" $b = "com.android" $c = "com.google.fake" $d = "system_package"
    condition: 2 of them
}

rule Android_System_Perm {
    strings: $a = "system_perm" $b = "signature_perm" $c = "system_only" $d = "privileged_perm"
    condition: 2 of them
}

rule Android_Protected_Perm {
    strings: $a = "protected_perm" $b = "signature_perm" $c = "platform_perm" $d = "system_perm"
    condition: 2 of them
}

rule Android_Dangerous_Perm {
    strings: $a = "dangerous_perm" $b = "high_risk_perm" $c = "critical_perm" $d = "risky_perm"
    condition: 2 of them
}

rule Android_Underground_Perm {
    strings: $a = "underground_perm" $b = "hidden_perm" $c = "secret_perm" $d = "internal_perm"
    condition: 2 of them
}

rule Android_Overlay_Perm {
    strings: $a = "overlay_perm" $b = "system_overlay" $c = "draw_overlay" $d = "alert_window"
    condition: 2 of them
}

rule Android_Usage_Perm {
    strings: $a = "usage_perm" $b = "access_usage" $c = "package_usage" $d = "usage_stats_perm"
    condition: 2 of them
}

rule Android_Notif_Perm {
    strings: $a = "notif_perm" $b = "notification_perm" $c = "bind_notif" $d = "listener_perm"
    condition: 2 of them
}

rule Android_A11y_Perm {
    strings: $a = "a11y_perm" $b = "accessibility_perm" $c = "bind_accessibility" $d = "a11y_service"
    condition: 2 of them
}

rule Android_Autofill_Perm {
    strings: $a = "autofill_perm" $b = "bind_autofill" $c = "autofill_service" $d = "auto_fill"
    condition: 2 of them
}

rule Android_VPN_Perm {
    strings: $a = "vpn_perm" $b = "bind_vpn" $c = "vpn_service" $d = "network_service"
    condition: 2 of them
}

rule Android_DeviceAdmin_Perm {
    strings: $a = "device_admin_perm" $b = "bind_admin" $c = "admin_receiver" $d = "device_policy"
    condition: 2 of them
}

rule Android_Bind_Service {
    strings: $a = "bind_service" $b = "service_connection" $c = "remote_service" $d = "aidl_service"
    condition: 2 of them
}

rule Android_Start_On_Boot {
    strings: $a = "boot_start" $b = "receiver_boot" $c = "boot_completed" $d = "auto_start"
    condition: 2 of them
}

rule Android_Persistent_App {
    strings: $a = "persistent_app" $b = "stay_alive" $c = "keep_alive" $d = "never_kill"
    condition: 2 of them
}

rule Android_Foreground_Service {
    strings: $a = "foreground_svc" $b = "fg_service" $c = "ongoing_notif" $d = "sticky_service"
    condition: 2 of them
}

rule Android_Critical_Service {
    strings: $a = "critical_svc" $b = "important_service" $c = "high_priority" $d = "urgent_service"
    condition: 2 of them
}

rule Android_System_Service {
    strings: $a = "system_service" $b = "core_service" $c = "platform_service" $d = "main_service"
    condition: 2 of them
}

rule Android_Mock_Provider {
    strings: $a = "mock_provider" $b = "fake_gps" $c = "mock_location" $d = "gps_spoof"
    condition: 2 of them
}

rule Android_Inject_Provider {
    strings: $a = "inject_provider" $b = "content_inject" $c = "provider_inject" $d = "uri_inject"
    condition: 2 of them
}

rule Android_Stub_Provider {
    strings: $a = "stub_provider" $b = "empty_provider" $c = "fake_provider" $d = "dummy_provider"
    condition: 2 of them
}

rule Android_Hijack_Provider {
    strings: $a = "hijack_provider" $b = "provider_hijack" $c = "content_hijack" $d = "uri_hijack"
    condition: 2 of them
}

rule Android_Leak_Provider {
    strings: $a = "leak_provider" $b = "exported_provider" $c = "open_provider" $d = "unprotected_provider"
    condition: 2 of them
}

rule Android_Weak_Provider {
    strings: $a = "weak_provider" $b = "insecure_provider" $c = "vulnerable_provider" $d = "unsafe_provider"
    condition: 2 of them
}

rule Android_SQL_Inject {
    strings: $a = "sql_inject" $b = "inject_sql" $c = "sql_attack" $d = "query_inject"
    condition: 2 of them
}

rule Android_NoSQL_Inject {
    strings: $a = "nosql_inject" $b = "inject_nosql" $c = "mongo_inject" $d = "nosql_attack"
    condition: 2 of them
}

rule Android_Command_Inject {
    strings: $a = "cmd_inject" $b = "shell_inject" $c = "exec_inject" $d = "runtime_exec"
    condition: 2 of them
}

rule Android_Path_Traversal {
    strings: $a = "path_traversal" $b = "dot_dot_slash" $c = "file_traversal" $d = "directory_traversal"
    condition: 2 of them
}

rule Android_File_Include {
    strings: $a = "file_include" $b = "include_file" $c = "read_file" $d = "open_file"
    condition: 2 of them
}

rule Android_SSRF {
    strings: $a = "ssrf" $b = "server_side" $c = "url_fetch" $d = "internal_request"
    condition: 2 of them
}

rule Android_XXE {
    strings: $a = "xxe" $b = "xml_entity" $c = "external_entity" $d = "xml_attack"
    condition: 2 of them
}

rule Android_Deserialize {
    strings: $a = "deserialize" $b = "unserialize" $c = "object_read" $d = "read_object"
    condition: 2 of them
}

rule Android_Memory_Corrupt {
    strings: $a = "memory_corrupt" $b = "buffer_overflow" $c = "heap_overflow" $d = "stack_overflow"
    condition: 2 of them
}

rule Android_Use_After_Free {
    strings: $a = "use_after_free" $b = "uaf" $c = "dangling_ptr" $d = "free_use"
    condition: 2 of them
}

rule Android_Double_Free {
    strings: $a = "double_free" $b = "free_twice" $c = "double_dealloc" $d = "repeated_free"
    condition: 2 of them
}
Android_Silent_Install {
    strings: $a = "silent_install" $b = "quiet_install" $c = "no_ui_install" $d = "background_install"
    condition: 2 of them
}

Android_Silent_Uninstall {
    strings: $a = "silent_uninstall" $b = "quiet_uninstall" $c = "no_ui_uninstall" $d = "background_remove"
    condition: 2 of them
}

Android_Silent_Update {
    strings: $a = "silent_update" $b = "quiet_update" $c = "force_update" $d = "auto_update_no_ui"
    condition: 2 of them
}

Android_Background_Download {
    strings: $a = "bg_download" $b = "background_dl" $c = "hidden_download" $d = "stealth_download"
    condition: 2 of them
}

Android_Background_Upload {
    strings: $a = "bg_upload" $b = "background_up" $c = "hidden_upload" $d = "stealth_upload"
    condition: 2 of them
}

Android_Wifi_Spy {
    strings: $a = "wifi_spy" $b = "wifi_steal" $c = "network_spy" $d = "packet_capture"
    condition: 2 of them
}

Android_Wifi_Password_Steal {
    strings: $a = "wifi_pass" $b = "wifi_password" $c = "wifi_cred" $d = "ssid_steal"
    condition: 2 of them
}

Android_Bluetooth_Leak {
    strings: $a = "bt_leak" $b = "bluetooth_leak" $c = "bt_spy" $d = "bluetooth_steal"
    condition: 2 of them
}

Android_NFC_Leak {
    strings: $a = "nfc_leak" $b = "nfc_steal" $c = "nfc_read" $d = "tag_read"
    condition: 2 of them
}

Android_IR_Spy {
    strings: $a = "ir_spy" $b = "infrared" $c = "ir_leak" $d = "ir_steal"
    condition: 2 of them
}

Android_USB_Leak {
    strings: $a = "usb_leak" $b = "usb_steal" $c = "usb_read" $d = "usb_spy"
    condition: 2 of them
}

Android_HDMI_Spy {
    strings: $a = "hdmi_spy" $b = "hdmi_capture" $c = "screen_mirror" $d = "display_capture"
    condition: 2 of them
}

Android_Cast_Spy {
    strings: $a = "cast_spy" $b = "chromecast" $c = "miracast" $d = "screen_cast"
    condition: 2 of them
}

Android_Miracast_Spy {
    strings: $a = "miracast_spy" $b = "wireless_display" $c = "wfd_spy" $d = "display_spy"
    condition: 2 of them
}

Android_AirPlay_Spy {
    strings: $a = "airplay_spy" $b = "apple_airplay" $c = "screen_airplay" $d = "airplay_leak"
    condition: 2 of them
}

Android_Screen_Share {
    strings: $a = "screen_share" $b = "share_screen" $c = "remote_screen" $d = "screen_broadcast"
    condition: 2 of them
}

Android_Remote_Control {
    strings: $a = "remote_control" $b = "remote_ctrl" $c = "control_phone" $d = "remote_access"
    condition: 2 of them
}

Android_Remote_Desktop {
    strings: $a = "remote_desktop" $b = "rdp" $c = "vnc" $d = "remote_view"
    condition: 2 of them
}

Android_TeamViewer_Hack {
    strings: $a = "teamviewer_hack" $b = "tv_hack" $c = "teamviewer_steal" $d = "remote_tv"
    condition: 2 of them
}

Android_AnyDesk_Hack {
    strings: $a = "anydesk_hack" $b = "ad_hack" $c = "anydesk_steal" $d = "remote_anydesk"
    condition: 2 of them
}

Android_Screen_Record_Spy {
    strings: $a = "screen_record_spy" $b = "rec_screen_hide" $c = "hidden_record" $d = "invisible_record"
    condition: 2 of them
}

Android_Audio_Record_Spy {
    strings: $a = "audio_record_spy" $b = "rec_audio_hide" $c = "hidden_audio" $d = "invisible_mic"
    condition: 2 of them
}

Android_Video_Record_Spy {
    strings: $a = "video_record_spy" $b = "rec_video_hide" $c = "hidden_video" $d = "invisible_cam"
    condition: 2 of them
}

Android_Photo_Spy {
    strings: $a = "photo_spy" $b = "take_photo_hide" $c = "hidden_photo" $d = "stealth_camera"
    condition: 2 of them
}

Android_Gallery_Spy {
    strings: $a = "gallery_spy" $b = "gallery_steal" $c = "read_gallery" $d = "photo_steal"
    condition: 2 of them
}

Android_Downloads_Spy {
    strings: $a = "downloads_spy" $b = "download_steal" $c = "read_downloads" $d = "file_steal"
    condition: 2 of them
}

Android_Documents_Spy {
    strings: $a = "documents_spy" $b = "doc_steal" $c = "read_docs" $d = "file_doc_steal"
    condition: 2 of them
}

Android_Music_Spy {
    strings: $a = "music_spy" $b = "audio_steal" $c = "read_music" $d = "mp3_steal"
    condition: 2 of them
}

Android_Video_Spy {
    strings: $a = "video_spy" $b = "video_steal" $c = "read_video" $d = "mp4_steal"
    condition: 2 of them
}

Android_APK_Stealer {
    strings: $a = "apk_steal" $b = "steal_apk" $c = "copy_apk" $d = "apk_extract"
    condition: 2 of them
}

Android_DEX_Stealer {
    strings: $a = "dex_steal" $b = "steal_dex" $c = "copy_dex" $d = "dex_extract"
    condition: 2 of them
}

Android_SO_Stealer {
    strings: $a = "so_steal" $b = "steal_so" $c = "copy_so" $d = "native_steal"
    condition: 2 of them
}

Android_OAT_Stealer {
    strings: $a = "oat_steal" $b = "steal_oat" $c = "copy_oat" $d = "art_steal"
    condition: 2 of them
}

Android_VDEX_Stealer {
    strings: $a = "vdex_steal" $b = "steal_vdex" $c = "copy_vdex" $d = "verify_steal"
    condition: 2 of them
}

Android_Resource_Stealer {
    strings: $a = "res_steal" $b = "steal_res" $c = "copy_res" $d = "resource_steal"
    condition: 2 of them
}

Android_Asset_Stealer {
    strings: $a = "asset_steal" $b = "steal_asset" $c = "copy_asset" $d = "asset_extract"
    condition: 2 of them
}

Android_Lib_Stealer {
    strings: $a = "lib_steal" $b = "steal_lib" $c = "copy_lib" $d = "library_steal"
    condition: 2 of them
}

Android_Config_Stealer {
    strings: $a = "config_steal" $b = "steal_config" $c = "copy_config" $d = "xml_steal"
    condition: 2 of them
}

Android_Encrypt_Key_Steal {
    strings: $a = "encrypt_key" $b = "key_steal" $c = "crypto_key" $d = "aes_key"
    condition: 2 of them
}

Android_Keystore_Steal {
    strings: $a = "keystore_steal" $b = "android_keystore" $c = "key_chain" $d = "secure_key"
    condition: 2 of them
}

Android_Biometric_Steal {
    strings: $a = "biometric_steal" $b = "fingerprint_steal" $c = "face_steal" $d = "iris_steal"
    condition: 2 of them
}

Android_PIN_Steal {
    strings: $a = "pin_steal" $b = "pin_code" $c = "lock_pin" $d = "pin_attack"
    condition: 2 of them
}

Android_Pattern_Steal {
    strings: $a = "pattern_steal" $b = "lock_pattern" $c = "pattern_attack" $d = "gesture_steal"
    condition: 2 of them
}

Android_Password_Steal_Adv {
    strings: $a = "password_adv" $b = "cred_steal" $c = "login_steal" $d = "pass_attack"
    condition: 2 of them
}

Android_Token_Steal_Adv {
    strings: $a = "token_adv" $b = "jwt_steal" $c = "oauth_token" $d = "bearer_token"
    condition: 2 of them
}

Android_Session_Steal {
    strings: $a = "session_adv" $b = "session_id" $c = "session_token" $d = "sid_steal"
    condition: 2 of them
}

Android_Cert_Steal {
    strings: $a = "cert_steal" $b = "certificate_steal" $c = "p12_steal" $d = "x509_steal"
    condition: 2 of them
}

Android_SSH_Key_Steal {
    strings: $a = "ssh_key_steal" $b = "id_rsa" $c = "ssh_private" $d = "authorized_keys"
    condition: 2 of them
}

Android_GPG_Key_Steal {
    strings: $a = "gpg_steal" $b = "pgp_key" $c = "private_gpg" $d = "gnupg_steal"
    condition: 2 of them
}

Android_API_Key_Steal {
    strings: $a = "api_key_steal" $b = "apikey" $c = "api_secret" $d = "access_key"
    condition: 2 of them
}

Android_Secret_Steal {
    strings: $a = "secret_steal" $b = "app_secret" $c = "client_secret" $d = "secret_key"
    condition: 2 of them
}

Android_Hash_Steal {
    strings: $a = "hash_steal" $b = "md5_hash" $c = "sha_hash" $d = "password_hash"
    condition: 2 of them
}

Android_Salt_Steal {
    strings: $a = "salt_steal" $b = "crypto_salt" $c = "hash_salt" $d = "random_salt"
    condition: 2 of them
}

Android_IV_Steal {
    strings: $a = "iv_steal" $b = "init_vector" $c = "crypto_iv" $d = "aes_iv"
    condition: 2 of them
}

Android_Nonce_Steal {
    strings: $a = "nonce_steal" $b = "crypto_nonce" $c = "random_nonce" $d = "replay_nonce"
    condition: 2 of them
}

Android_KDF_Steal {
    strings: $a = "kdf_steal" $b = "pbkdf2" $c = "bcrypt" $d = "scrypt"
    condition: 2 of them
}

Android_Random_Steal {
    strings: $a = "random_steal" $b = "secure_random" $c = "random_bytes" $d = "prng_steal"
    condition: 2 of them
}

Android_UUID_Steal {
    strings: $a = "uuid_steal" $b = "device_uuid" $c = "android_id" $d = "unique_id"
    condition: 2 of them
}

Android_Advertising_ID_Steal {
    strings: $a = "ad_id_steal" $b = "advertising_id" $c = "google_ad_id" $d = "gaid"
    condition: 2 of them
}

Android_Device_ID_Steal {
    strings: $a = "device_id_steal" $b = "phone_id" $c = "device_id_android" $d = "build_serial"
    condition: 2 of them
}

Android_Sim_ID_Steal {
    strings: $a = "sim_id_steal" $b = "sim_serial" $c = "iccid" $d = "imsi"
    condition: 2 of them
}

Android_Network_ID_Steal {
    strings: $a = "net_id_steal" $b = "network_id" $c = "subscriber_id" $d = "mcc_mnc"
    condition: 2 of them
}

Android_Fingerprint_Spy {
    strings: $a = "fp_spy" $b = "fingerprint_spy" $c = "biometric_fp" $d = "finger_hijack"
    condition: 2 of them
}

Android_FaceID_Spy {
    strings: $a = "face_spy" $b = "faceid_spy" $c = "facial_recog" $d = "face_hijack"
    condition: 2 of them
}

Android_Iris_Spy {
    strings: $a = "iris_spy" $b = "iris_scan" $c = "eye_spy" $d = "iris_hijack"
    condition: 2 of them
}

Android_Voice_Spy {
    strings: $a = "voice_spy" $b = "voice_hijack" $c = "voice_match_spy" $d = "audio_auth"
    condition: 2 of them
}

Android_Gesture_Spy {
    strings: $a = "gesture_spy" $b = "swipe_spy" $c = "touch_spy" $d = "motion_hijack"
    condition: 2 of them
}

Android_Tilt_Spy {
    strings: $a = "tilt_spy" $b = "gyro_spy" $c = "accelerometer_spy" $d = "sensor_hijack"
    condition: 2 of them
}

Android_Proximity_Spy {
    strings: $a = "prox_spy" $b = "proximity_sensor" $c = "near_spy" $d = "distance_hijack"
    condition: 2 of them
}

Android_Light_Spy {
    strings: $a = "light_spy" $b = "ambient_light" $c = "brightness_spy" $d = "lux_sensor"
    condition: 2 of them
}

Android_Pressure_Spy {
    strings: $a = "pressure_spy" $b = "barometer" $c = "air_pressure" $d = "pressure_sensor"
    condition: 2 of them
}

Android_Temp_Spy_Adv {
    strings: $a = "temp_spy_adv" $b = "temperature_sensor" $c = "thermometer" $d = "heat_sensor"
    condition: 2 of them
}

Android_Humidity_Spy {
    strings: $a = "humidity_spy" $b = "humidity_sensor" $c = "moisture_sensor" $d = "wet_sensor"
    condition: 2 of them
}

Android_Magnetic_Spy {
    strings: $a = "magnetic_spy" $b = "magnetometer" $c = "compass_spy" $d = "field_sensor"
    condition: 2 of them
}

Android_Step_Spy {
    strings: $a = "step_spy" $b = "step_counter" $c = "pedometer" $d = "step_detector"
    condition: 2 of them
}

Android_Heartrate_Spy {
    strings: $a = "heart_spy" $b = "heart_rate" $c = "hr_sensor" $d = "cardio_spy"
    condition: 2 of them
}

Android_Oxygen_Spy {
    strings: $a = "oxygen_spy" $b = "spo2" $c = "blood_oxygen" $d = "pulse_ox"
    condition: 2 of them
}

Android_Stress_Spy {
    strings: $a = "stress_spy" $b = "stress_level" $c = "hrv" $d = "heart_var"
    condition: 2 of them
}

Android_Sleep_Spy {
    strings: $a = "sleep_spy" $b = "sleep_track" $c = "sleep_phase" $d = "rest_spy"
    condition: 2 of them
}

Android_Activity_Spy {
    strings: $a = "activity_spy" $b = "physical_activity" $c = "motion_activity" $d = "exercise_spy"
    condition: 2 of them
}

Android_Floor_Spy {
    strings: $a = "floor_spy" $b = "floor_count" $c = "stairs_spy" $d = "level_spy"
    condition: 2 of them
}

Android_Calorie_Spy {
    strings: $a = "calorie_spy" $b = "calorie_count" $c = "burn_spy" $d = "energy_spy"
    condition: 2 of them
}

Android_Distance_Spy {
    strings: $a = "dist_spy" $b = "distance_track" $c = "walk_spy" $d = "run_spy"
    condition: 2 of them
}

Android_Speed_Spy {
    strings: $a = "speed_spy" $b = "velocity_spy" $c = "kmh_spy" $d = "mph_spy"
    condition: 2 of them
}

Android_Altitude_Spy {
    strings: $a = "altitude_spy" $b = "height_spy" $c = "elevation_spy" $d = "above_sea"
    condition: 2 of them
}

Android_Depth_Spy {
    strings: $a = "depth_spy" $b = "underwater_spy" $c = "pressure_depth" $d = "dive_spy"
    condition: 2 of them
}

Android_Pitch_Spy {
    strings: $a = "pitch_spy" $b = "angle_spy" $c = "rotation_spy" $d = "orientation_spy"
    condition: 2 of them
}

Android_Roll_Spy {
    strings: $a = "roll_spy" $b = "tilt_roll" $c = "side_angle" $d = "lateral_spy"
    condition: 2 of them
}

Android_Yaw_Spy {
    strings: $a = "yaw_spy" $b = "heading_spy" $c = "direction_spy" $d = "azimuth_spy"
    condition: 2 of them
}

Android_Quaternion_Spy {
    strings: $a = "quat_spy" $b = "quaternion" $c = "4d_rotation" $d = "orientation_quat"
    condition: 2 of them
}

Android_Rotation_Spy {
    strings: $a = "rot_spy" $b = "rotation_matrix" $c = "vector_spy" $d = "rotate_spy"
    condition: 2 of them
}

Android_Gravity_Spy {
    strings: $a = "gravity_spy" $b = "gravity_sensor" $c = "g_force_spy" $d = "gravity_vec"
    condition: 2 of them
}

Android_Linear_Accel_Spy {
    strings: $a = "linear_accel" $b = "accel_spy" $c = "linear_spy" $d = "motion_spy"
    condition: 2 of them
}

Android_Significant_Motion {
    strings: $a = "sig_motion" $b = "significant_move" $c = "large_motion" $d = "motion_event"
    condition: 2 of them
}

Android_Stationary_Spy {
    strings: $a = "stationary_spy" $b = "still_spy" $c = "idle_spy" $d = "no_motion"
    condition: 2 of them
}

Android_Vehicle_Spy {
    strings: $a = "vehicle_spy" $b = "car_spy" $c = "driving_spy" $d = "auto_motion"
    condition: 2 of them
}

Android_Bicycle_Spy {
    strings: $a = "bike_spy" $b = "cycling_spy" $c = "bicycle_motion" $d = "ride_spy"
    condition: 2 of them
}

Android_Walking_Spy {
    strings: $a = "walk_spy_adv" $b = "ambulation_spy" $c = "foot_spy" $d = "gait_spy"
    condition: 2 of them
}

Android_Running_Spy {
    strings: $a = "run_spy_adv" $b = "jog_spy" $c = "sprint_spy" $d = "run_track"
    condition: 2 of them
}
Android_Geofence_Spy {
    strings: $a = "geofence_spy" $b = "geo_boundary" $c = "zone_spy" $d = "region_monitor"
    condition: 2 of them
}

Android_Beacon_Spy {
    strings: $a = "beacon_spy" $b = "ble_beacon" $c = "ibeacon" $d = "eddystone"
    condition: 2 of them
}

Android_Nearby_Spy {
    strings: $a = "nearby_spy" $b = "nearby_devices" $c = "device_discover" $d = "proximity_scan"
    condition: 2 of them
}

Android_Wifi_Rtt_Spy {
    strings: $a = "wifi_rtt" $b = "round_trip" $c = "distance_measure" $d = "rtt_spy"
    condition: 2 of them
}

Android_Uwb_Spy {
    strings: $a = "uwb_spy" $b = "ultra_wideband" $c = "uwb_distance" $d = "fine_ranging"
    condition: 2 of them
}

Android_Thread_Network_Spy {
    strings: $a = "thread_net" $b = "thread_protocol" $c = "mesh_spy" $d = "802_15_4"
    condition: 2 of them
}

Android_Zigbee_Spy {
    strings: $a = "zigbee_spy" $b = "zigbee_protocol" $c = "zigbee_sniff" $d = "ieee_802_15_4"
    condition: 2 of them
}

Android_Zwave_Spy {
    strings: $a = "zwave_spy" $b = "z_wave" $c = "zwave_sniff" $d = "home_automation"
    condition: 2 of them
}

Android_Lora_Spy {
    strings: $a = "lora_spy" $b = "lorawan" $c = "lora_sniff" $d = "long_range"
    condition: 2 of them
}

Android_Sigfox_Spy {
    strings: $a = "sigfox_spy" $b = "sigfox_protocol" $c = "iot_sigfox" $d = "low_power_wan"
    condition: 2 of them
}

Android_NB_IoT_Spy {
    strings: $a = "nb_iot" $b = "narrowband" $c = "cellular_iot" $d = "lte_m"
    condition: 2 of them
}

Android_5G_Spy {
    strings: $a = "5g_spy" $b = "nr_spy" $c = "5g_sniff" $d = "new_radio"
    condition: 2 of them
}

Android_4G_Spy {
    strings: $a = "4g_spy" $b = "lte_spy" $c = "volte_spy" $d = "lte_sniff"
    condition: 2 of them
}

Android_3G_Spy {
    strings: $a = "3g_spy" $b = "umts_spy" $c = "wcdma_spy" $d = "hsdpa_spy"
    condition: 2 of them
}

Android_GSM_Spy {
    strings: $a = "gsm_spy" $b = "2g_spy" $c = "edge_spy" $d = "gprs_sniff"
    condition: 2 of them
}

Android_CDMA_Spy {
    strings: $a = "cdma_spy" $b = "cdma2000" $c = "evdo_spy" $d = "1xrtt"
    condition: 2 of them
}

Android_Cell_Tower_Spy {
    strings: $a = "cell_tower" $b = "base_station" $c = "cell_id" $d = "lac_spy"
    condition: 2 of them
}

Android_Neighbor_Cell_Spy {
    strings: $a = "neighbor_cell" $b = "adjacent_cell" $c = "cell_scan" $d = "neighbor_spy"
    condition: 2 of them
}

Android_Signal_Strength_Adv {
    strings: $a = "signal_adv" $b = "rssi_spy" $c = "rsrp_spy" $d = "snr_spy"
    condition: 2 of them
}

Android_Band_Spy {
    strings: $a = "band_spy" $b = "frequency_band" $c = "channel_spy" $d = "arfcn"
    condition: 2 of them
}

Android_Handover_Spy {
    strings: $a = "handover_spy" $b = "cell_handover" $c = "handoff_spy" $d = "mobility_spy"
    condition: 2 of them
}

Android_Roaming_Spy_Adv {
    strings: $a = "roaming_adv" $b = "data_roaming_adv" $c = "roam_scan" $d = "net_roam"
    condition: 2 of them
}

Android_APN_Spy {
    strings: $a = "apn_spy" $b = "access_point" $c = "apn_config" $d = "apn_steal"
    condition: 2 of them
}

Android_MMS_Spy {
    strings: $a = "mms_spy" $b = "multimedia_msg" $c = "mms_steal" $d = "mms_intercept"
    condition: 2 of them
}

Android_RCS_Spy {
    strings: $a = "rcs_spy" $b = "rich_comm" $c = "chat_spy" $d = "rcs_intercept"
    condition: 2 of them
}

Android_VoIP_Spy {
    strings: $a = "voip_spy" $b = "sip_spy" $c = "call_spy" $d = "voip_intercept"
    condition: 2 of them
}

Android_WebRTC_Spy {
    strings: $a = "webrtc_spy" $b = "rtc_spy" $c = "peer_connection" $d = "media_stream"
    condition: 2 of them
}

Android_RTSP_Spy {
    strings: $a = "rtsp_spy" $b = "real_time_stream" $c = "streaming_spy" $d = "rtp_spy"
    condition: 2 of them
}

Android_HLS_Spy {
    strings: $a = "hls_spy" $b = "http_live" $c = "m3u8_spy" $d = "ts_steal"
    condition: 2 of them
}

Android_DASH_Spy {
    strings: $a = "dash_spy" $b = "mpeg_dash" $c = "adaptive_stream" $d = "mpd_spy"
    condition: 2 of them
}

Android_DRM_Spy {
    strings: $a = "drm_spy" $b = "widevine" $c = "playready" $d = "drm_steal"
    condition: 2 of them
}

Android_License_Spy {
    strings: $a = "license_spy" $b = "lic_steal" $c = "license_key" $d = "activation_key"
    condition: 2 of them
}

Android_Subscription_Spy {
    strings: $a = "sub_spy" $b = "subscription_steal" $c = "plan_steal" $d = "billing_spy"
    condition: 2 of them
}

Android_Receipt_Spy {
    strings: $a = "receipt_spy" $b = "purchase_receipt" $c = "invoice_steal" $d = "order_spy"
    condition: 2 of them
}

Android_Invoice_Spy {
    strings: $a = "invoice_spy" $b = "bill_steal" $c = "payment_invoice" $d = "charge_spy"
    condition: 2 of them
}

Android_Refund_Spy {
    strings: $a = "refund_spy" $b = "refund_steal" $c = "money_back" $d = "return_spy"
    condition: 2 of them
}

Android_Coupon_Spy {
    strings: $a = "coupon_spy" $b = "discount_steal" $c = "voucher_spy" $d = "promo_steal"
    condition: 2 of them
}

Android_Loyalty_Spy {
    strings: $a = "loyalty_spy" $b = "reward_steal" $c = "points_spy" $d = "member_steal"
    condition: 2 of them
}

Android_GiftCard_Spy {
    strings: $a = "giftcard_spy" $b = "gift_steal" $c = "card_balance" $d = "gc_steal"
    condition: 2 of them
}

Android_StoredValue_Spy {
    strings: $a = "stored_value" $b = "prepaid_steal" $c = "sv_card" $d = "value_steal"
    condition: 2 of them
}

Android_E_Wallet_Spy {
    strings: $a = "ewallet_spy" $b = "digital_wallet" $c = "wallet_steal_adv" $d = "mobile_money"
    condition: 2 of them
}

Android_Crypto_Exchange_Spy {
    strings: $a = "crypto_exchange" $b = "exchange_steal" $c = "trade_spy" $d = "order_steal"
    condition: 2 of them
}

Android_Defi_Spy {
    strings: $a = "defi_spy" $b = "decentralized" $c = "swap_steal" $d = "liquidity_spy"
    condition: 2 of them
}

Android_NFT_Spy {
    strings: $a = "nft_spy" $b = "nft_steal" $c = "token_steal_adv" $d = "metadata_steal"
    condition: 2 of them
}

Android_Metamask_Adv {
    strings: $a = "metamask_adv" $b = "mm_steal_adv" $c = "wallet_connect_adv" $d = "seed_adv"
    condition: 2 of them
}

Android_TrustWallet_Adv {
    strings: $a = "trust_adv" $b = "tw_steal_adv" $c = "multicoin_steal" $d = "wallet_adv"
    condition: 2 of them
}

Android_Coinbase_Adv {
    strings: $a = "coinbase_adv" $b = "cb_steal_adv" $c = "exchange_adv" $d = "portfolio_steal"
    condition: 2 of them
}

Android_Binance_Adv {
    strings: $a = "binance_adv" $b = "bnb_adv" $c = "exchange_steal" $d = "trade_steal"
    condition: 2 of them
}

Android_Kraken_Adv {
    strings: $a = "kraken_adv" $b = "kr_steal_adv" $c = "pro_steal" $d = "exchange_kr"
    condition: 2 of them
}

Android_Bybit_Spy {
    strings: $a = "bybit_spy" $b = "bybit_steal" $c = "derivatives_steal" $d = "perpetual_steal"
    condition: 2 of them
}