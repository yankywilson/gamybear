/*
   GAMYBEAR / UAC-0241 — String-based YARA rules
   ===============================================
   Author:    Yanky Wilson <github.com/yankywilson>
   Reference: CERT-UA#18329 (2025-11-18)
   Sample:    f4cfbd86609b558a76e43a8da7a47b211d4c498d1167b65bf43aa199e4a252fd
   License:   MIT

   These rules anchor on string constants embedded in the GAMYBEAR binary by
   the Go compiler. Because the operator retained DWARF debug info, source
   file paths, struct field names, and JSON keys are all directly observable.
*/

import "pe"
import "hash"

rule GAMYBEAR_Source_Path_Identity
{
    meta:
        description = "GAMYBEAR backdoor (UAC-0241) — operator source file path"
        author      = "Yanky Wilson"
        date        = "2026-05-24"
        version     = "1.0"
        reference   = "https://cert.gov.ua/article/6286219"
        sample      = "f4cfbd86609b558a76e43a8da7a47b211d4c498d1167b65bf43aa199e4a252fd"
        confidence  = "high"
        tlp         = "white"

    strings:
        // The operator's source file path is embedded in .gopclntab by the
        // Go compiler because debug info was not stripped (-ldflags='-s -w'
        // was not used). This single string is essentially diagnostic.
        $src_path      = "Z:/Builder/out/g4myb34r_backdoor.go" ascii

        // The operator's developer username appears in every module path.
        $operator_user = "C:/Users/fuckthereversers/go/pkg/mod" ascii

        // Hardcoded C2 URL (literal in main.main).
        $c2_url        = "https://185.223.93.102" ascii

        // PE Go magic — confirms Go-compiled binary, reduces false positives.
        $go_magic      = "go.buildid" ascii

    condition:
        uint16(0) == 0x5A4D                  // MZ
        and filesize < 20MB
        and $go_magic
        and (
            $src_path
            or $operator_user
            or ($c2_url and 2 of them)
        )
}

rule GAMYBEAR_C2_Endpoint_Strings
{
    meta:
        description = "GAMYBEAR backdoor — C2 endpoint path triple"
        author      = "Yanky Wilson"
        date        = "2026-05-24"
        version     = "1.0"
        confidence  = "high"

    strings:
        // Three distinct endpoint path strings — the triple is unique to GAMYBEAR
        // and used by all three goroutines (listener, sender, register).
        $endpoint_register  = "/register" ascii
        $endpoint_get_cmd   = "/c2/get_commands/" ascii
        $endpoint_cmd_out   = "/c2/command_out/" ascii

        // The persistence file path (compiled with backslash escape).
        $persistence_path   = "\\updater.json" ascii

        // The JSON key triple for the registration wire payload.
        $json_key_uuid      = "\"uuid\"" ascii
        $json_key_hostname  = "\"hostname\"" ascii
        $json_key_ipaddr    = "\"ip_address\"" ascii

        // The JSON struct field tag for the persistence file.
        $json_update_server = "\"update_server\"" ascii

        // The "Nop" sleep keyword for the listener.
        $nop_keyword        = "Nop" ascii fullword

        // Go runtime / build markers to constrain false-positive surface.
        $go_magic           = "go.buildid" ascii
        $go_version         = "go1.21" ascii

    condition:
        uint16(0) == 0x5A4D
        and filesize < 20MB
        and $go_magic
        and (
            // Either: all three C2 paths present (high confidence)
            (3 of ($endpoint_*))
            // Or: persistence path + registration schema keys (high confidence)
            or ($persistence_path and $json_update_server and 2 of ($json_key_*))
        )
}

rule GAMYBEAR_Function_Names_gopclntab
{
    meta:
        description = "GAMYBEAR backdoor — operator function names from gopclntab"
        author      = "Yanky Wilson"
        date        = "2026-05-24"
        version     = "1.0"
        confidence  = "high"
        note        = "Targets the package-prefixed Go symbol names exposed in gopclntab."

    strings:
        // Operator's package main function names. The snake_case naming is
        // non-idiomatic for Go and is a strong fingerprint.
        $fn_main_main      = "main.main" ascii fullword
        $fn_main_confExist = "main.confExist" ascii fullword
        $fn_main_register  = "main.register" ascii fullword
        $fn_main_listener  = "main.listener" ascii fullword
        $fn_main_run_cmd   = "main.run_command" ascii fullword
        $fn_main_executor  = "main.executor" ascii fullword
        $fn_main_sender    = "main.sender" ascii fullword

        // Type equality functions (compiler-generated for defined struct types).
        $type_eq_config    = "type.eq.main.Config" ascii fullword
        $type_eq_response  = "type.eq.main.Response" ascii fullword

        $go_magic          = "go.buildid" ascii

    condition:
        uint16(0) == 0x5A4D
        and filesize < 20MB
        and $go_magic
        and 5 of ($fn_main_*)
        and any of ($type_eq_*)
}

rule GAMYBEAR_Build_Metadata
{
    meta:
        description = "GAMYBEAR backdoor — Go runtime build metadata"
        author      = "Yanky Wilson"
        date        = "2026-05-24"
        version     = "1.0"
        confidence  = "medium"
        note        = "BuildID is per-build; this rule targets the November 2025 build specifically."

    strings:
        // Exact BuildID prefix from go.buildinfo (per-build hash; specific to this exact binary).
        $build_id_prefix = "pXjhKBRwl8Jz266eHpWV" ascii

        // Go version string (broader; matches any binary built with go1.21.0).
        $go_version_exact = "go1.21.0" ascii

        // Combined operator markers.
        $marker_builder  = "Z:/Builder/out/" ascii
        $marker_user     = "fuckthereversers" ascii

    condition:
        uint16(0) == 0x5A4D
        and filesize < 20MB
        and (
            $build_id_prefix    // exact match — this build
            or (
                $go_version_exact
                and ($marker_builder or $marker_user)
            )
        )
}

rule GAMYBEAR_Master
{
    meta:
        description = "GAMYBEAR backdoor (UAC-0241) — master rule combining multiple signals"
        author      = "Yanky Wilson"
        date        = "2026-05-24"
        version     = "1.0"
        confidence  = "high"
        reference   = "https://cert.gov.ua/article/6286219"
        family      = "GAMYBEAR"
        actor       = "UAC-0241"
        sample      = "f4cfbd86609b558a76e43a8da7a47b211d4c498d1167b65bf43aa199e4a252fd"

    condition:
        GAMYBEAR_Source_Path_Identity
        or GAMYBEAR_C2_Endpoint_Strings
        or GAMYBEAR_Function_Names_gopclntab
        or GAMYBEAR_Build_Metadata
}
