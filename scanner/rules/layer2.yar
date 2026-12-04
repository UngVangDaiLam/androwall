// Indicators of techniques, not malware signatures or family attribution.
rule DEX_Dynamic_Load_Reflection {
    meta:
        title = "DEX chứa chỉ báo nạp mã động và reflection"
        severity = "low"
        technique = "dynamic_dex"
    strings:
        $loader1 = "Ldalvik/system/DexClassLoader;" ascii
        $loader2 = "Ldalvik/system/InMemoryDexClassLoader;" ascii
        $reflection = "Ljava/lang/reflect/Method;" ascii
    condition:
        uint32(0) == 0x0a786564 and 1 of ($loader*) and $reflection
}

rule DEX_Cipher_Base64 {
    meta:
        title = "DEX chứa API mã hóa và Base64"
        severity = "info"
        technique = "encoded_string"
    strings:
        $cipher = "Ljavax/crypto/Cipher;" ascii
        $base64a = "Landroid/util/Base64;" ascii
        $base64b = "Ljava/util/Base64" ascii
    condition:
        uint32(0) == 0x0a786564 and $cipher and 1 of ($base64*)
}

// Native_Dynamic_Linker (dlopen + dlsym) da bo 24/11/2026: khop 18/75 app sach, chi 14/118 app doc
// (moi thu vien native deu dung). Nap native van duoc bao boi native_loading (Tang 2) va Native_DEX_Loader.

rule Native_DEX_Loader {
    meta:
        title = "Thư viện native chứa chỉ báo nạp DEX"
        severity = "low"
        technique = "dynamic_dex"
    strings:
        $dex1 = "DexClassLoader" ascii
        $dex2 = "InMemoryDexClassLoader" ascii
        $dex3 = "DexFile" ascii
        $jni = "JNI_OnLoad" ascii
    condition:
        uint32(0) == 0x464c457f and $jni and 1 of ($dex*)
}

// ---------------------------------------------------------------------------
// Bo luat bo sung 16/11/2026 (Lam). Van la CHI BAO KY THUAT, khong phai chu ky ho ma doc:
// app sach cung co the khop (vd app bao mat dung packer, app tro nang hop phap).
// Moi luat co anh xa capability trong scanner/capabilities.py; luat moi phai them o ca hai noi.
// ---------------------------------------------------------------------------

rule DEX_Packer_Stub {
    meta:
        title = "DEX chứa lớp vỏ của bộ đóng gói/bảo vệ mã (packer)"
        severity = "low"
        technique = "packer"
    strings:
        $jiagu_stub = "Lcom/stub/StubApp;" ascii
        $bangcle = "Lcom/secneo/apkwrapper/" ascii
        $legu = "Lcom/tencent/StubShell/" ascii
        $baidu = "Lcom/baidu/protect/StubApplication;" ascii
        $ijiami = "Lcom/shell/SuperApplication;" ascii
        // Chi dung mo ta lop (Lxxx;): SDK chong gian lan hay LIET KE ten thu vien packer
        // (vd libjiagu, libDexHelper) de do tim, nen ten thu vien gay bao dong gia.
    condition:
        uint32(0) == 0x0a786564 and any of them
}


rule DEX_Accessibility_Automation {
    meta:
        title = "DEX dùng dịch vụ trợ năng để tự đọc và thao tác giao diện"
        severity = "low"
        technique = "accessibility_automation"
    strings:
        $svc = "Landroid/accessibilityservice/AccessibilityService;" ascii
        $gesture = "dispatchGesture" ascii
        $global = "performGlobalAction" ascii
        $root = "getRootInActiveWindow" ascii
        $act = "performAction" ascii
    condition:
        uint32(0) == 0x0a786564 and $svc and $root and $act and ($gesture or $global)
}

rule DEX_SMS_Interception {
    meta:
        title = "DEX đọc SMS đến và chặn không cho ứng dụng khác nhận (abortBroadcast)"
        severity = "low"
        technique = "sms_interception"
    strings:
        $pdu = "createFromPdu" ascii
        $abort = "abortBroadcast" ascii
        $body = "getMessageBody" ascii
        $from = "getOriginatingAddress" ascii
        $from2 = "getDisplayOriginatingAddress" ascii
    condition:
        uint32(0) == 0x0a786564 and $pdu and $abort and ($body or $from or $from2)
}

rule DEX_Device_Admin_Lock {
    meta:
        title = "DEX dùng quyền quản trị thiết bị để khóa máy, đổi mật khẩu hoặc xóa dữ liệu"
        severity = "low"
        technique = "device_admin_lock"
    strings:
        $dpm = "Landroid/app/admin/DevicePolicyManager;" ascii
        $lock = "lockNow" ascii
        $reset = "resetPassword" ascii
        $wipe = "wipeData" ascii
    condition:
        uint32(0) == 0x0a786564 and $dpm and 2 of ($lock, $reset, $wipe)
}

rule DEX_Telegram_Bot_API {
    meta:
        title = "DEX chứa địa chỉ API bot Telegram (kênh nhận lệnh/gửi dữ liệu)"
        severity = "low"
        technique = "messaging_c2"
    strings:
        $bot = "api.telegram.org/bot" ascii nocase
    condition:
        uint32(0) == 0x0a786564 and $bot
}

// Do may ao tach 2 muc (24/11/2026). Ca 5/75 app sach khop ban cu deu la app tai chinh (SDK chong gian lan);
// $f/$g/$h gap o 0-1/75 sach nhung 4-8/118 doc. Ban manh: tinh diem. Ban yeu: chi hien thi (display_only).
rule DEX_Emulator_Checks {
    meta:
        title = "DEX kiểm tra nhiều dấu hiệu máy ảo/giả lập (có dấu hiệu QEMU chuyên sâu)"
        severity = "info"
        technique = "anti_analysis"
    strings:
        $a = "goldfish" ascii
        $b = "ranchu" ascii
        $c = "init.svc.qemud" ascii
        $d = "ro.kernel.qemu" ascii
        $e = "genymotion" ascii nocase
        $f = "/dev/socket/qemud" ascii
        $g = "/system/lib/libc_malloc_debug_qemu.so" ascii
        $h = "generic_x86" ascii
    condition:
        uint32(0) == 0x0a786564 and 3 of them and 1 of ($f, $g, $h)
}

rule DEX_Emulator_Checks_Weak {
    meta:
        title = "DEX có vài dấu hiệu dò máy ảo (thường gặp ở SDK chống gian lận; chỉ hiển thị, không tính điểm)"
        severity = "info"
        technique = "anti_analysis_weak"
        display_only = true
    strings:
        $a = "goldfish" ascii
        $b = "ranchu" ascii
        $c = "init.svc.qemud" ascii
        $d = "ro.kernel.qemu" ascii
        $e = "genymotion" ascii nocase
        $f = "/dev/socket/qemud" ascii
        $g = "/system/lib/libc_malloc_debug_qemu.so" ascii
        $h = "generic_x86" ascii
    condition:
        uint32(0) == 0x0a786564 and 3 of them and not ($f or $g or $h)
}

rule Frida_Detection {
    meta:
        title = "Mã kiểm tra sự có mặt của Frida (công cụ giám sát động)"
        severity = "info"
        technique = "anti_analysis"
    strings:
        $server = "frida-server" ascii nocase
        $re = "re.frida.server" ascii
        $agent = "frida-agent" ascii
        $gum = "gum-js-loop" ascii
        $gadget = "frida-gadget" ascii nocase
    condition:
        (uint32(0) == 0x0a786564 or uint32(0) == 0x464c457f) and any of them
}

rule Native_Anti_Debug {
    meta:
        title = "Thư viện native kiểm tra trình gỡ lỗi (TracerPid/ptrace)"
        severity = "info"
        technique = "anti_analysis"
    strings:
        $tracer = "TracerPid" ascii
        $ptrace = "ptrace" ascii
        $status = "/proc/self/status" ascii
    condition:
        uint32(0) == 0x464c457f and $tracer and $ptrace and $status
}
