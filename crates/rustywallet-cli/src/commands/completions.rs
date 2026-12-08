use anyhow::{anyhow, Result};

/// Generate shell completion scripts for bash, zsh, fish, or powershell (zero external deps).
pub fn run(shell: &str) -> Result<()> {
    let script = match shell.to_ascii_lowercase().as_str() {
        "bash" => BASH_COMPLETIONS,
        "zsh" => ZSH_COMPLETIONS,
        "fish" => FISH_COMPLETIONS,
        "powershell" | "pwsh" => POWERSHELL_COMPLETIONS,
        other => {
            return Err(anyhow!(
                "Unsupported shell '{}' (expected bash, zsh, fish, or powershell)",
                other
            ))
        }
    };
    print!("{}", script);
    Ok(())
}

const BASH_COMPLETIONS: &str = r#"_rustywallet() {
    local i cur prev opts cmd
    COMPREPLY=()
    cur="${COMP_WORDS[COMP_CWORD]}"
    prev="${COMP_WORDS[COMP_CWORD-1]}"
    cmd=""

    for i in "${COMP_WORDS[@]:1:COMP_CWORD-1}"; do
        case "$i" in
            generate|keygen|mnemonic|address|hd|sign|verify|descriptor|tx|psbt|vanity|lightning|import|export|qr|labels|vault|policy|mcp|electrum|mempool|tui|completions)
                cmd="$i"
                break
                ;;
        esac
    done

    if [[ -z "$cmd" ]]; then
        opts="generate keygen mnemonic address hd sign verify descriptor tx psbt vanity lightning import export qr labels vault policy mcp electrum mempool tui completions --json --no-color --help --version"
        COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
        return 0
    fi

    case "$cmd" in
        generate|keygen)
            opts="--format --network --count --json --no-color --help"
            ;;
        mnemonic)
            opts="--words --passphrase --validate --show-seed --network --json --no-color --help"
            ;;
        address)
            opts="derive inspect --json --no-color --help"
            ;;
        hd)
            opts="--mnemonic --xprv --xpub --passphrase --path --address-type --account --change --index --count --network --show-xpub --bip85 --bip85-words --json --no-color --help"
            ;;
        sign)
            opts="--key --message --format --hash --json --no-color --help"
            ;;
        verify)
            opts="--address --message --signature --format --hash --json --no-color --help"
            ;;
        descriptor)
            opts="inspect derive checksum --json --no-color --help"
            ;;
        tx)
            opts="inspect fee --json --no-color --help"
            ;;
        psbt)
            opts="inspect combine finalize extract --json --no-color --help"
            ;;
        vanity)
            opts="--pattern --type --network --case-insensitive --threads --max-attempts --estimate-only --json --no-color --help"
            ;;
        lightning)
            opts="invoice offer preimage --json --no-color --help"
            ;;
        import)
            opts="--file --password --network --json --no-color --help"
            ;;
        export)
            opts="--key --format --address-type --network --password --amount --label --message --json --no-color --help"
            ;;
        qr)
            opts="encode decode --json --no-color --help"
            ;;
        labels)
            opts="validate import export --json --no-color --help"
            ;;
        vault)
            opts="init unlock show add-label --json --no-color --help"
            ;;
        policy)
            opts="inheritance social-recovery htlc --json --no-color --help"
            ;;
        mcp)
            opts="--policy --allow-mainnet --max-tx-sats --daily-limit-sats --help"
            ;;
        electrum)
            opts="balance utxo history tx broadcast fees height --server --port --no-ssl --json --no-color --help"
            ;;
        mempool)
            opts="fees address utxo tx broadcast height --network --url --json --no-color --help"
            ;;
        tui)
            opts="--tab --network --help"
            ;;
        completions)
            opts="bash zsh fish powershell --help"
            ;;
    esac
    COMPREPLY=( $(compgen -W "${opts}" -- "${cur}") )
}
complete -F _rustywallet -o bashdefault -o default rustywallet
"#;

const ZSH_COMPLETIONS: &str = r#"#compdef rustywallet

_rustywallet() {
    local -a commands
    commands=(
        'generate:Generate random secp256k1 private key(s)'
        'keygen:Alias for generate'
        'mnemonic:Generate or validate BIP39 mnemonic phrases'
        'address:Derive or inspect Bitcoin/Ethereum addresses'
        'hd:BIP32/44/84/86/85 HD wallet derivation (mnemonic/xprv/xpub)'
        'sign:Sign messages or digests (BIP-137, EIP-191, ECDSA, BIP340 Schnorr)'
        'verify:Verify signatures (exits non-zero on invalid)'
        'descriptor:Inspect, derive, and checksum BIP380-386 output descriptors'
        'tx:Inspect raw Bitcoin transactions and estimate fees/vsize'
        'psbt:Inspect, combine, finalize, and extract BIP174/370 PSBTs'
        'vanity:Search for Bitcoin/Ethereum vanity addresses or estimate difficulty'
        'lightning:Inspect BOLT11 invoices, BOLT12 offers, and generate payment preimages'
        'import:Auto-detect and import keys, descriptors, or wallet files'
        'export:Export keys as WIF, hex, JSON, paper wallet, descriptor, BIP21, or BIP38'
        'qr:Air-gapped BBQr animated QR split/join and terminal/SVG rendering'
        'labels:Import, export, deduplicate, and validate BIP-329 wallet labels'
        'vault:Authenticated encrypted local vault (scrypt + ChaCha20 + HMAC-SHA256)'
        'policy:Compile Taproot vault policies (Inheritance, Social Recovery, HTLC)'
        'mcp:Launch non-custodial Bitcoin MCP stdio server for AI agents'
        'electrum:Query balance, UTXOs, history, fees, and broadcast via Electrum'
        'mempool:Query fees, addresses, UTXOs, transactions, and broadcast via Mempool.space'
        'tui:Launch interactive 5-tab Bitcoin developer terminal workbench (TUI)'
        'completions:Generate shell completion scripts'
    )

    _arguments -C \
        '--json[Emit machine-readable JSON output]' \
        '--no-color[Disable ANSI colored output]' \
        '(-h --help)'{-h,--help}'[Show help]' \
        '(-V --version)'{-V,--version}'[Show version]' \
        '1: :->cmds' \
        '*::arg:->args'

    case "$state" in
        cmds)
            _describe 'command' commands
            ;;
        args)
            case "$line[1]" in
                address) _values 'subcommand' derive inspect ;;
                descriptor) _values 'subcommand' inspect derive checksum ;;
                tx) _values 'subcommand' inspect fee ;;
                psbt) _values 'subcommand' inspect combine finalize extract ;;
                lightning) _values 'subcommand' invoice offer preimage ;;
                qr) _values 'subcommand' encode decode ;;
                labels) _values 'subcommand' validate import export ;;
                vault) _values 'subcommand' init unlock show add-label ;;
                policy) _values 'subcommand' inheritance social-recovery htlc ;;
                electrum) _values 'subcommand' balance utxo history tx broadcast fees height ;;
                mempool) _values 'subcommand' fees address utxo tx broadcast height ;;
                tui) _values 'option' --tab --network --help ;;
                completions) _values 'shell' bash zsh fish powershell ;;
            esac
            ;;
    esac
}

_rustywallet "$@"
"#;

const FISH_COMPLETIONS: &str = r#"complete -c rustywallet -f
complete -c rustywallet -l json -d 'Emit machine-readable JSON output'
complete -c rustywallet -l no-color -d 'Disable ANSI colored output'

set -l cmds generate keygen mnemonic address hd sign verify descriptor tx psbt vanity lightning import export qr labels vault policy mcp electrum mempool tui completions
complete -c rustywallet -n "not __fish_seen_subcommand_from $cmds" -a generate -d 'Generate random private key(s)'
complete -c rustywallet -n "not __fish_seen_subcommand_from $cmds" -a keygen -d 'Alias for generate'
complete -c rustywallet -n "not __fish_seen_subcommand_from $cmds" -a mnemonic -d 'Generate or validate BIP39 mnemonic'
complete -c rustywallet -n "not __fish_seen_subcommand_from $cmds" -a address -d 'Derive or inspect addresses'
complete -c rustywallet -n "not __fish_seen_subcommand_from $cmds" -a hd -d 'HD wallet derivation (BIP32/44/84/86/85)'
complete -c rustywallet -n "not __fish_seen_subcommand_from $cmds" -a sign -d 'Sign message or digest'
complete -c rustywallet -n "not __fish_seen_subcommand_from $cmds" -a verify -d 'Verify signature'
complete -c rustywallet -n "not __fish_seen_subcommand_from $cmds" -a descriptor -d 'BIP380-386 descriptor tools'
complete -c rustywallet -n "not __fish_seen_subcommand_from $cmds" -a tx -d 'Raw transaction inspector and fee calculator'
complete -c rustywallet -n "not __fish_seen_subcommand_from $cmds" -a psbt -d 'BIP174/370 PSBT inspector and combiner'
complete -c rustywallet -n "not __fish_seen_subcommand_from $cmds" -a vanity -d 'Vanity address generator'
complete -c rustywallet -n "not __fish_seen_subcommand_from $cmds" -a lightning -d 'BOLT11/BOLT12/preimage tools'
complete -c rustywallet -n "not __fish_seen_subcommand_from $cmds" -a import -d 'Auto-detect key/wallet importer'
complete -c rustywallet -n "not __fish_seen_subcommand_from $cmds" -a export -d 'Multi-format key exporter'
complete -c rustywallet -n "not __fish_seen_subcommand_from $cmds" -a qr -d 'BBQr animated QR split/join and terminal/SVG renderer'
complete -c rustywallet -n "not __fish_seen_subcommand_from $cmds" -a labels -d 'BIP-329 wallet labels import/export/validate'
complete -c rustywallet -n "not __fish_seen_subcommand_from $cmds" -a vault -d 'Authenticated encrypted local vault'
complete -c rustywallet -n "not __fish_seen_subcommand_from $cmds" -a policy -d 'Taproot vault policy compiler (Inheritance/SocialRecovery/HTLC)'
complete -c rustywallet -n "not __fish_seen_subcommand_from $cmds" -a mcp -d 'Non-custodial Bitcoin MCP stdio server'
complete -c rustywallet -n "not __fish_seen_subcommand_from $cmds" -a electrum -d 'Electrum blockchain queries and broadcast'
complete -c rustywallet -n "not __fish_seen_subcommand_from $cmds" -a mempool -d 'Mempool.space API queries and broadcast'
complete -c rustywallet -n "not __fish_seen_subcommand_from $cmds" -a tui -d 'Interactive 5-tab Bitcoin developer terminal workbench'
complete -c rustywallet -n "not __fish_seen_subcommand_from $cmds" -a completions -d 'Generate shell completions'

complete -c rustywallet -n "__fish_seen_subcommand_from address" -a "derive inspect"
complete -c rustywallet -n "__fish_seen_subcommand_from descriptor" -a "inspect derive checksum"
complete -c rustywallet -n "__fish_seen_subcommand_from tx" -a "inspect fee"
complete -c rustywallet -n "__fish_seen_subcommand_from psbt" -a "inspect combine finalize extract"
complete -c rustywallet -n "__fish_seen_subcommand_from lightning" -a "invoice offer preimage"
complete -c rustywallet -n "__fish_seen_subcommand_from qr" -a "encode decode"
complete -c rustywallet -n "__fish_seen_subcommand_from labels" -a "validate import export"
complete -c rustywallet -n "__fish_seen_subcommand_from vault" -a "init unlock show add-label"
complete -c rustywallet -n "__fish_seen_subcommand_from policy" -a "inheritance social-recovery htlc"
complete -c rustywallet -n "__fish_seen_subcommand_from electrum" -a "balance utxo history tx broadcast fees height"
complete -c rustywallet -n "__fish_seen_subcommand_from mempool" -a "fees address utxo tx broadcast height"
complete -c rustywallet -n "__fish_seen_subcommand_from tui" -l tab -xa "wallet inspect vault qr network" -d 'Initial tab'
complete -c rustywallet -n "__fish_seen_subcommand_from tui" -l network -xa "mainnet testnet" -d 'Initial Bitcoin network'
complete -c rustywallet -n "__fish_seen_subcommand_from completions" -a "bash zsh fish powershell"
"#;

const POWERSHELL_COMPLETIONS: &str = r#"Register-ArgumentCompleter -Native -CommandName 'rustywallet' -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)
    $commands = @(
        'generate', 'keygen', 'mnemonic', 'address', 'hd', 'sign', 'verify',
        'descriptor', 'tx', 'psbt', 'vanity', 'lightning', 'import', 'export',
        'qr', 'labels', 'vault', 'policy', 'mcp',
        'electrum', 'mempool', 'tui', 'completions'
    )
    $tokens = $commandAst.CommandElements
    if ($tokens.Count -le 2) {
        $commands | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
            [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
        }
        return
    }
    $sub = switch ($tokens[1].Extent.Text) {
        'address'     { @('derive', 'inspect') }
        'descriptor'  { @('inspect', 'derive', 'checksum') }
        'tx'          { @('inspect', 'fee') }
        'psbt'        { @('inspect', 'combine', 'finalize', 'extract') }
        'lightning'   { @('invoice', 'offer', 'preimage') }
        'qr'          { @('encode', 'decode') }
        'labels'      { @('validate', 'import', 'export') }
        'vault'       { @('init', 'unlock', 'show', 'add-label') }
        'policy'      { @('inheritance', 'social-recovery', 'htlc') }
        'electrum'    { @('balance', 'utxo', 'history', 'tx', 'broadcast', 'fees', 'height') }
        'mempool'     { @('fees', 'address', 'utxo', 'tx', 'broadcast', 'height') }
        'tui'         { @('--tab', '--network', '--help') }
        'completions' { @('bash', 'zsh', 'fish', 'powershell') }
        default       { @('--json', '--no-color', '--help') }
    }
    $sub | Where-Object { $_ -like "$wordToComplete*" } | ForEach-Object {
        [System.Management.Automation.CompletionResult]::new($_, $_, 'ParameterValue', $_)
    }
}
"#;
