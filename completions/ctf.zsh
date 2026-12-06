#compdef ctf

autoload -U is-at-least

_ctf() {
    typeset -A opt_args
    typeset -a _arguments_options
    local ret=1

    if is-at-least 5.2; then
        _arguments_options=(-s -S -C)
    else
        _arguments_options=(-s -C)
    fi

    local context curcontext="$curcontext" state line
    _arguments "${_arguments_options[@]}" : \
'-w+[Path to CTF workspace directory]:PATH:_files' \
'--workspace=[Path to CTF workspace directory]:PATH:_files' \
'--output=[Output format (human, json, ndjson, plain)]:output_format:(human json ndjson plain)' \
'--color=[Color output policy (auto, always, never)]:COLOR:(auto always never)' \
'--lang=[Display language (en, vi)]:LANG:(en vi)' \
'--proxy=[Proxy URL for outbound HTTP requests]:URL:_default' \
'--theme=[Override active UCS_ExOdia theme palette]:NAME:_default' \
'(--output --ndjson --plain)--json[Emit structured JSON envelope to stdout]' \
'(--output --json --plain)--ndjson[Emit newline-delimited JSON to stdout]' \
'(--output --json --ndjson)--plain[Emit ANSI-free TSV to stdout]' \
'(-v --verbose)-q[Suppress non-essential diagnostics]' \
'(-v --verbose)--quiet[Suppress non-essential diagnostics]' \
'*-v[Increase diagnostic verbosity (-v, -vv)]' \
'*--verbose[Increase diagnostic verbosity (-v, -vv)]' \
'-k[Disable TLS certificate verification for self-signed CTF targets]' \
'--insecure[Disable TLS certificate verification for self-signed CTF targets]' \
'-h[Print help]' \
'--help[Print help]' \
'-V[Print version]' \
'--version[Print version]' \
":: :_ctf_commands" \
"*::: :->ctf" \
&& ret=0
    case $state in
    (ctf)
        words=($line[1] "${words[@]}")
        (( CURRENT += 1 ))
        curcontext="${curcontext%:*:*}:ctf-command-$line[1]:"
        case $line[1] in
            (doctor)
_arguments "${_arguments_options[@]}" : \
'-c+[Session cookie string, raw HTTP request, or cookie file path]:COOKIE:_default' \
'--cookie=[Session cookie string, raw HTTP request, or cookie file path]:COOKIE:_default' \
'-t+[API authentication token]:TOKEN:_default' \
'--token=[API authentication token]:TOKEN:_default' \
'-w+[Path to CTF workspace directory]:PATH:_files' \
'--workspace=[Path to CTF workspace directory]:PATH:_files' \
'--output=[Output format (human, json, ndjson, plain)]:output_format:(human json ndjson plain)' \
'--color=[Color output policy (auto, always, never)]:COLOR:(auto always never)' \
'--lang=[Display language (en, vi)]:LANG:(en vi)' \
'--proxy=[Proxy URL for outbound HTTP requests]:URL:_default' \
'--theme=[Override active UCS_ExOdia theme palette]:NAME:_default' \
'--runtime[Check local runtime tools and workspace health]' \
'(--output --ndjson --plain)--json[Emit structured JSON envelope to stdout]' \
'(--output --json --plain)--ndjson[Emit newline-delimited JSON to stdout]' \
'(--output --json --ndjson)--plain[Emit ANSI-free TSV to stdout]' \
'(-v --verbose)-q[Suppress non-essential diagnostics]' \
'(-v --verbose)--quiet[Suppress non-essential diagnostics]' \
'*-v[Increase diagnostic verbosity (-v, -vv)]' \
'*--verbose[Increase diagnostic verbosity (-v, -vv)]' \
'-k[Disable TLS certificate verification for self-signed CTF targets]' \
'--insecure[Disable TLS certificate verification for self-signed CTF targets]' \
'-h[Print help]' \
'--help[Print help]' \
'-V[Print version]' \
'--version[Print version]' \
'::url -- Optional platform URL to probe:_default' \
&& ret=0
;;
(pull)
_arguments "${_arguments_options[@]}" : \
'-c+[Session cookie string, raw HTTP request, or cookie file path]:COOKIE:_default' \
'--cookie=[Session cookie string, raw HTTP request, or cookie file path]:COOKIE:_default' \
'-t+[API authentication token]:TOKEN:_default' \
'--token=[API authentication token]:TOKEN:_default' \
'--platform=[Force a specific platform adapter key]:KEY:_default' \
'--verify=[Attachment integrity verification mode (fast, normal, strict)]:MODE:_default' \
'--flag-format=[Explicit flag format regex override]:REGEX:_default' \
'-w+[Path to CTF workspace directory]:PATH:_files' \
'--workspace=[Path to CTF workspace directory]:PATH:_files' \
'--output=[Output format (human, json, ndjson, plain)]:output_format:(human json ndjson plain)' \
'--color=[Color output policy (auto, always, never)]:COLOR:(auto always never)' \
'--lang=[Display language (en, vi)]:LANG:(en vi)' \
'--proxy=[Proxy URL for outbound HTTP requests]:URL:_default' \
'--theme=[Override active UCS_ExOdia theme palette]:NAME:_default' \
'--no-download[Skip downloading challenge attachments]' \
'--no-triage[Skip automated binary/container/web triage]' \
'(--output --ndjson --plain)--json[Emit structured JSON envelope to stdout]' \
'(--output --json --plain)--ndjson[Emit newline-delimited JSON to stdout]' \
'(--output --json --ndjson)--plain[Emit ANSI-free TSV to stdout]' \
'(-v --verbose)-q[Suppress non-essential diagnostics]' \
'(-v --verbose)--quiet[Suppress non-essential diagnostics]' \
'*-v[Increase diagnostic verbosity (-v, -vv)]' \
'*--verbose[Increase diagnostic verbosity (-v, -vv)]' \
'-k[Disable TLS certificate verification for self-signed CTF targets]' \
'--insecure[Disable TLS certificate verification for self-signed CTF targets]' \
'-h[Print help]' \
'--help[Print help]' \
'-V[Print version]' \
'--version[Print version]' \
'::url -- CTF platform URL (defaults to workspace recorded platform URL):_default' \
&& ret=0
;;
(status)
_arguments "${_arguments_options[@]}" : \
'-c+[Filter by canonical or raw category]:CATEGORY:_default' \
'--category=[Filter by canonical or raw category]:CATEGORY:_default' \
'-w+[Path to CTF workspace directory]:PATH:_files' \
'--workspace=[Path to CTF workspace directory]:PATH:_files' \
'--output=[Output format (human, json, ndjson, plain)]:output_format:(human json ndjson plain)' \
'--color=[Color output policy (auto, always, never)]:COLOR:(auto always never)' \
'--lang=[Display language (en, vi)]:LANG:(en vi)' \
'--proxy=[Proxy URL for outbound HTTP requests]:URL:_default' \
'--theme=[Override active UCS_ExOdia theme palette]:NAME:_default' \
'--unsolved[Show only unsolved challenges]' \
'(--output --ndjson --plain)--json[Emit structured JSON envelope to stdout]' \
'(--output --json --plain)--ndjson[Emit newline-delimited JSON to stdout]' \
'(--output --json --ndjson)--plain[Emit ANSI-free TSV to stdout]' \
'(-v --verbose)-q[Suppress non-essential diagnostics]' \
'(-v --verbose)--quiet[Suppress non-essential diagnostics]' \
'*-v[Increase diagnostic verbosity (-v, -vv)]' \
'*--verbose[Increase diagnostic verbosity (-v, -vv)]' \
'-k[Disable TLS certificate verification for self-signed CTF targets]' \
'--insecure[Disable TLS certificate verification for self-signed CTF targets]' \
'-h[Print help]' \
'--help[Print help]' \
'-V[Print version]' \
'--version[Print version]' \
&& ret=0
;;
(submit)
_arguments "${_arguments_options[@]}" : \
'--flag-format=[Explicit flag format regex override]:REGEX:_default' \
'-w+[Path to CTF workspace directory]:PATH:_files' \
'--workspace=[Path to CTF workspace directory]:PATH:_files' \
'--output=[Output format (human, json, ndjson, plain)]:output_format:(human json ndjson plain)' \
'--color=[Color output policy (auto, always, never)]:COLOR:(auto always never)' \
'--lang=[Display language (en, vi)]:LANG:(en vi)' \
'--proxy=[Proxy URL for outbound HTTP requests]:URL:_default' \
'--theme=[Override active UCS_ExOdia theme palette]:NAME:_default' \
'--force[Bypass duplicate-history confirmation guard]' \
'(--output --ndjson --plain)--json[Emit structured JSON envelope to stdout]' \
'(--output --json --plain)--ndjson[Emit newline-delimited JSON to stdout]' \
'(--output --json --ndjson)--plain[Emit ANSI-free TSV to stdout]' \
'(-v --verbose)-q[Suppress non-essential diagnostics]' \
'(-v --verbose)--quiet[Suppress non-essential diagnostics]' \
'*-v[Increase diagnostic verbosity (-v, -vv)]' \
'*--verbose[Increase diagnostic verbosity (-v, -vv)]' \
'-k[Disable TLS certificate verification for self-signed CTF targets]' \
'--insecure[Disable TLS certificate verification for self-signed CTF targets]' \
'-h[Print help]' \
'--help[Print help]' \
'-V[Print version]' \
'--version[Print version]' \
':challenge -- Challenge ID, slug, or name:_default' \
':flag -- Flag string to submit:_default' \
&& ret=0
;;
(hoard)
_arguments "${_arguments_options[@]}" : \
'-w+[Path to CTF workspace directory]:PATH:_files' \
'--workspace=[Path to CTF workspace directory]:PATH:_files' \
'--output=[Output format (human, json, ndjson, plain)]:output_format:(human json ndjson plain)' \
'--color=[Color output policy (auto, always, never)]:COLOR:(auto always never)' \
'--lang=[Display language (en, vi)]:LANG:(en vi)' \
'--proxy=[Proxy URL for outbound HTTP requests]:URL:_default' \
'--theme=[Override active UCS_ExOdia theme palette]:NAME:_default' \
'(--list)--remove[Remove the hoarded flag for the challenge]' \
'(--remove)--list[List all hoarded flags in the workspace]' \
'--force[Overwrite an existing hoarded flag]' \
'(--output --ndjson --plain)--json[Emit structured JSON envelope to stdout]' \
'(--output --json --plain)--ndjson[Emit newline-delimited JSON to stdout]' \
'(--output --json --ndjson)--plain[Emit ANSI-free TSV to stdout]' \
'(-v --verbose)-q[Suppress non-essential diagnostics]' \
'(-v --verbose)--quiet[Suppress non-essential diagnostics]' \
'*-v[Increase diagnostic verbosity (-v, -vv)]' \
'*--verbose[Increase diagnostic verbosity (-v, -vv)]' \
'-k[Disable TLS certificate verification for self-signed CTF targets]' \
'--insecure[Disable TLS certificate verification for self-signed CTF targets]' \
'-h[Print help]' \
'--help[Print help]' \
'-V[Print version]' \
'--version[Print version]' \
'::challenge -- Challenge ID, slug, or name:_default' \
'::flag -- Flag string to store locally:_default' \
&& ret=0
;;
(watch)
_arguments "${_arguments_options[@]}" : \
'-i+[Polling interval in seconds]:SECS:_default' \
'--interval=[Polling interval in seconds]:SECS:_default' \
'-w+[Path to CTF workspace directory]:PATH:_files' \
'--workspace=[Path to CTF workspace directory]:PATH:_files' \
'--output=[Output format (human, json, ndjson, plain)]:output_format:(human json ndjson plain)' \
'--color=[Color output policy (auto, always, never)]:COLOR:(auto always never)' \
'--lang=[Display language (en, vi)]:LANG:(en vi)' \
'--proxy=[Proxy URL for outbound HTTP requests]:URL:_default' \
'--theme=[Override active UCS_ExOdia theme palette]:NAME:_default' \
'--no-keepalive[Disable automatic container keepalive renewal]' \
'(--output --ndjson --plain)--json[Emit structured JSON envelope to stdout]' \
'(--output --json --plain)--ndjson[Emit newline-delimited JSON to stdout]' \
'(--output --json --ndjson)--plain[Emit ANSI-free TSV to stdout]' \
'(-v --verbose)-q[Suppress non-essential diagnostics]' \
'(-v --verbose)--quiet[Suppress non-essential diagnostics]' \
'*-v[Increase diagnostic verbosity (-v, -vv)]' \
'*--verbose[Increase diagnostic verbosity (-v, -vv)]' \
'-k[Disable TLS certificate verification for self-signed CTF targets]' \
'--insecure[Disable TLS certificate verification for self-signed CTF targets]' \
'-h[Print help]' \
'--help[Print help]' \
'-V[Print version]' \
'--version[Print version]' \
&& ret=0
;;
(instance)
_arguments "${_arguments_options[@]}" : \
'-w+[Path to CTF workspace directory]:PATH:_files' \
'--workspace=[Path to CTF workspace directory]:PATH:_files' \
'--output=[Output format (human, json, ndjson, plain)]:output_format:(human json ndjson plain)' \
'--color=[Color output policy (auto, always, never)]:COLOR:(auto always never)' \
'--lang=[Display language (en, vi)]:LANG:(en vi)' \
'--proxy=[Proxy URL for outbound HTTP requests]:URL:_default' \
'--theme=[Override active UCS_ExOdia theme palette]:NAME:_default' \
'--approve-rotate[Approve rotating a dead instance with a new flag]' \
'(--output --ndjson --plain)--json[Emit structured JSON envelope to stdout]' \
'(--output --json --plain)--ndjson[Emit newline-delimited JSON to stdout]' \
'(--output --json --ndjson)--plain[Emit ANSI-free TSV to stdout]' \
'(-v --verbose)-q[Suppress non-essential diagnostics]' \
'(-v --verbose)--quiet[Suppress non-essential diagnostics]' \
'*-v[Increase diagnostic verbosity (-v, -vv)]' \
'*--verbose[Increase diagnostic verbosity (-v, -vv)]' \
'-k[Disable TLS certificate verification for self-signed CTF targets]' \
'--insecure[Disable TLS certificate verification for self-signed CTF targets]' \
'-h[Print help]' \
'--help[Print help]' \
'-V[Print version]' \
'--version[Print version]' \
':action -- Action\: start, stop, extend, status:_default' \
':challenge -- Challenge ID, slug, or name:_default' \
&& ret=0
;;
(rank)
_arguments "${_arguments_options[@]}" : \
'--top=[Show top N teams]:N:_default' \
'-w+[Path to CTF workspace directory]:PATH:_files' \
'--workspace=[Path to CTF workspace directory]:PATH:_files' \
'--output=[Output format (human, json, ndjson, plain)]:output_format:(human json ndjson plain)' \
'--color=[Color output policy (auto, always, never)]:COLOR:(auto always never)' \
'--lang=[Display language (en, vi)]:LANG:(en vi)' \
'--proxy=[Proxy URL for outbound HTTP requests]:URL:_default' \
'--theme=[Override active UCS_ExOdia theme palette]:NAME:_default' \
'(--output --ndjson --plain)--json[Emit structured JSON envelope to stdout]' \
'(--output --json --plain)--ndjson[Emit newline-delimited JSON to stdout]' \
'(--output --json --ndjson)--plain[Emit ANSI-free TSV to stdout]' \
'(-v --verbose)-q[Suppress non-essential diagnostics]' \
'(-v --verbose)--quiet[Suppress non-essential diagnostics]' \
'*-v[Increase diagnostic verbosity (-v, -vv)]' \
'*--verbose[Increase diagnostic verbosity (-v, -vv)]' \
'-k[Disable TLS certificate verification for self-signed CTF targets]' \
'--insecure[Disable TLS certificate verification for self-signed CTF targets]' \
'-h[Print help]' \
'--help[Print help]' \
'-V[Print version]' \
'--version[Print version]' \
&& ret=0
;;
(triage)
_arguments "${_arguments_options[@]}" : \
'-w+[Path to CTF workspace directory]:PATH:_files' \
'--workspace=[Path to CTF workspace directory]:PATH:_files' \
'--output=[Output format (human, json, ndjson, plain)]:output_format:(human json ndjson plain)' \
'--color=[Color output policy (auto, always, never)]:COLOR:(auto always never)' \
'--lang=[Display language (en, vi)]:LANG:(en vi)' \
'--proxy=[Proxy URL for outbound HTTP requests]:URL:_default' \
'--theme=[Override active UCS_ExOdia theme palette]:NAME:_default' \
'(--output --ndjson --plain)--json[Emit structured JSON envelope to stdout]' \
'(--output --json --plain)--ndjson[Emit newline-delimited JSON to stdout]' \
'(--output --json --ndjson)--plain[Emit ANSI-free TSV to stdout]' \
'(-v --verbose)-q[Suppress non-essential diagnostics]' \
'(-v --verbose)--quiet[Suppress non-essential diagnostics]' \
'*-v[Increase diagnostic verbosity (-v, -vv)]' \
'*--verbose[Increase diagnostic verbosity (-v, -vv)]' \
'-k[Disable TLS certificate verification for self-signed CTF targets]' \
'--insecure[Disable TLS certificate verification for self-signed CTF targets]' \
'-h[Print help]' \
'--help[Print help]' \
'-V[Print version]' \
'--version[Print version]' \
'::challenge -- Optional challenge ID, slug, or name:_default' \
&& ret=0
;;
(search)
_arguments "${_arguments_options[@]}" : \
'--mode=[Search mode\: hybrid, meta, files, regex]:MODE:_default' \
'--limit=[Maximum number of results]:LIMIT:_default' \
'-w+[Path to CTF workspace directory]:PATH:_files' \
'--workspace=[Path to CTF workspace directory]:PATH:_files' \
'--output=[Output format (human, json, ndjson, plain)]:output_format:(human json ndjson plain)' \
'--color=[Color output policy (auto, always, never)]:COLOR:(auto always never)' \
'--lang=[Display language (en, vi)]:LANG:(en vi)' \
'--proxy=[Proxy URL for outbound HTTP requests]:URL:_default' \
'--theme=[Override active UCS_ExOdia theme palette]:NAME:_default' \
'(--output --ndjson --plain)--json[Emit structured JSON envelope to stdout]' \
'(--output --json --plain)--ndjson[Emit newline-delimited JSON to stdout]' \
'(--output --json --ndjson)--plain[Emit ANSI-free TSV to stdout]' \
'(-v --verbose)-q[Suppress non-essential diagnostics]' \
'(-v --verbose)--quiet[Suppress non-essential diagnostics]' \
'*-v[Increase diagnostic verbosity (-v, -vv)]' \
'*--verbose[Increase diagnostic verbosity (-v, -vv)]' \
'-k[Disable TLS certificate verification for self-signed CTF targets]' \
'--insecure[Disable TLS certificate verification for self-signed CTF targets]' \
'-h[Print help]' \
'--help[Print help]' \
'-V[Print version]' \
'--version[Print version]' \
':query -- Search query or regex pattern:_default' \
&& ret=0
;;
(storage)
_arguments "${_arguments_options[@]}" : \
'-o+[Output path for export/archive]:PATH:_files' \
'--out=[Output path for export/archive]:PATH:_files' \
'--redact=[Redaction policy\: smart, strict, none]:REDACT:_default' \
'-w+[Path to CTF workspace directory]:PATH:_files' \
'--workspace=[Path to CTF workspace directory]:PATH:_files' \
'--output=[Output format (human, json, ndjson, plain)]:output_format:(human json ndjson plain)' \
'--color=[Color output policy (auto, always, never)]:COLOR:(auto always never)' \
'--lang=[Display language (en, vi)]:LANG:(en vi)' \
'--proxy=[Proxy URL for outbound HTTP requests]:URL:_default' \
'--theme=[Override active UCS_ExOdia theme palette]:NAME:_default' \
'(--output --ndjson --plain)--json[Emit structured JSON envelope to stdout]' \
'(--output --json --plain)--ndjson[Emit newline-delimited JSON to stdout]' \
'(--output --json --ndjson)--plain[Emit ANSI-free TSV to stdout]' \
'(-v --verbose)-q[Suppress non-essential diagnostics]' \
'(-v --verbose)--quiet[Suppress non-essential diagnostics]' \
'*-v[Increase diagnostic verbosity (-v, -vv)]' \
'*--verbose[Increase diagnostic verbosity (-v, -vv)]' \
'-k[Disable TLS certificate verification for self-signed CTF targets]' \
'--insecure[Disable TLS certificate verification for self-signed CTF targets]' \
'-h[Print help]' \
'--help[Print help]' \
'-V[Print version]' \
'--version[Print version]' \
':action -- Action\: usage, export, archive, clean:_default' \
'::target -- Optional target challenge or path:_default' \
&& ret=0
;;
(git)
_arguments "${_arguments_options[@]}" : \
'--remote=[Remote repository URL or name]:REMOTE:_default' \
'-m+[Commit message]:MESSAGE:_default' \
'--message=[Commit message]:MESSAGE:_default' \
'-w+[Path to CTF workspace directory]:PATH:_files' \
'--workspace=[Path to CTF workspace directory]:PATH:_files' \
'--output=[Output format (human, json, ndjson, plain)]:output_format:(human json ndjson plain)' \
'--color=[Color output policy (auto, always, never)]:COLOR:(auto always never)' \
'--lang=[Display language (en, vi)]:LANG:(en vi)' \
'--proxy=[Proxy URL for outbound HTTP requests]:URL:_default' \
'--theme=[Override active UCS_ExOdia theme palette]:NAME:_default' \
'--force[Force operation when permitted]' \
'(--output --ndjson --plain)--json[Emit structured JSON envelope to stdout]' \
'(--output --json --plain)--ndjson[Emit newline-delimited JSON to stdout]' \
'(--output --json --ndjson)--plain[Emit ANSI-free TSV to stdout]' \
'(-v --verbose)-q[Suppress non-essential diagnostics]' \
'(-v --verbose)--quiet[Suppress non-essential diagnostics]' \
'*-v[Increase diagnostic verbosity (-v, -vv)]' \
'*--verbose[Increase diagnostic verbosity (-v, -vv)]' \
'-k[Disable TLS certificate verification for self-signed CTF targets]' \
'--insecure[Disable TLS certificate verification for self-signed CTF targets]' \
'-h[Print help]' \
'--help[Print help]' \
'-V[Print version]' \
'--version[Print version]' \
':action -- Action\: init, status, checkpoint, sync, finish:_default' \
&& ret=0
;;
(bot)
_arguments "${_arguments_options[@]}" : \
'-w+[Path to CTF workspace directory]:PATH:_files' \
'--workspace=[Path to CTF workspace directory]:PATH:_files' \
'--output=[Output format (human, json, ndjson, plain)]:output_format:(human json ndjson plain)' \
'--color=[Color output policy (auto, always, never)]:COLOR:(auto always never)' \
'--lang=[Display language (en, vi)]:LANG:(en vi)' \
'--proxy=[Proxy URL for outbound HTTP requests]:URL:_default' \
'--theme=[Override active UCS_ExOdia theme palette]:NAME:_default' \
'(--output --ndjson --plain)--json[Emit structured JSON envelope to stdout]' \
'(--output --json --plain)--ndjson[Emit newline-delimited JSON to stdout]' \
'(--output --json --ndjson)--plain[Emit ANSI-free TSV to stdout]' \
'(-v --verbose)-q[Suppress non-essential diagnostics]' \
'(-v --verbose)--quiet[Suppress non-essential diagnostics]' \
'*-v[Increase diagnostic verbosity (-v, -vv)]' \
'*--verbose[Increase diagnostic verbosity (-v, -vv)]' \
'-k[Disable TLS certificate verification for self-signed CTF targets]' \
'--insecure[Disable TLS certificate verification for self-signed CTF targets]' \
'-h[Print help]' \
'--help[Print help]' \
'-V[Print version]' \
'--version[Print version]' \
":: :_ctf__subcmd__bot_commands" \
"*::: :->bot" \
&& ret=0

    case $state in
    (bot)
        words=($line[1] "${words[@]}")
        (( CURRENT += 1 ))
        curcontext="${curcontext%:*:*}:ctf-bot-command-$line[1]:"
        case $line[1] in
            (models)
_arguments "${_arguments_options[@]}" : \
'--family=[Filter by model family (gemini, claude)]:FAMILY:_default' \
'-w+[Path to CTF workspace directory]:PATH:_files' \
'--workspace=[Path to CTF workspace directory]:PATH:_files' \
'--output=[Output format (human, json, ndjson, plain)]:output_format:(human json ndjson plain)' \
'--color=[Color output policy (auto, always, never)]:COLOR:(auto always never)' \
'--lang=[Display language (en, vi)]:LANG:(en vi)' \
'--proxy=[Proxy URL for outbound HTTP requests]:URL:_default' \
'--theme=[Override active UCS_ExOdia theme palette]:NAME:_default' \
'(--output --ndjson --plain)--json[Emit structured JSON envelope to stdout]' \
'(--output --json --plain)--ndjson[Emit newline-delimited JSON to stdout]' \
'(--output --json --ndjson)--plain[Emit ANSI-free TSV to stdout]' \
'(-v --verbose)-q[Suppress non-essential diagnostics]' \
'(-v --verbose)--quiet[Suppress non-essential diagnostics]' \
'*-v[Increase diagnostic verbosity (-v, -vv)]' \
'*--verbose[Increase diagnostic verbosity (-v, -vv)]' \
'-k[Disable TLS certificate verification for self-signed CTF targets]' \
'--insecure[Disable TLS certificate verification for self-signed CTF targets]' \
'-h[Print help]' \
'--help[Print help]' \
'-V[Print version]' \
'--version[Print version]' \
&& ret=0
;;
(plan)
_arguments "${_arguments_options[@]}" : \
'-c+[Filter by canonical or raw category]:CAT:_default' \
'--category=[Filter by canonical or raw category]:CAT:_default' \
'--model=[Override default solver model slug or alias]:MODEL:_default' \
'--scout-model=[Override default scout model slug or alias]:MODEL:_default' \
'--solvers=[Override parallel solver slots (1-4)]:N:_default' \
'--scouts=[Override scout count (0-4)]:M:_default' \
'-w+[Path to CTF workspace directory]:PATH:_files' \
'--workspace=[Path to CTF workspace directory]:PATH:_files' \
'--output=[Output format (human, json, ndjson, plain)]:output_format:(human json ndjson plain)' \
'--color=[Color output policy (auto, always, never)]:COLOR:(auto always never)' \
'--lang=[Display language (en, vi)]:LANG:(en vi)' \
'--proxy=[Proxy URL for outbound HTTP requests]:URL:_default' \
'--theme=[Override active UCS_ExOdia theme palette]:NAME:_default' \
'--ai-planner[Enable structured AI planner mode]' \
'(--output --ndjson --plain)--json[Emit structured JSON envelope to stdout]' \
'(--output --json --plain)--ndjson[Emit newline-delimited JSON to stdout]' \
'(--output --json --ndjson)--plain[Emit ANSI-free TSV to stdout]' \
'(-v --verbose)-q[Suppress non-essential diagnostics]' \
'(-v --verbose)--quiet[Suppress non-essential diagnostics]' \
'*-v[Increase diagnostic verbosity (-v, -vv)]' \
'*--verbose[Increase diagnostic verbosity (-v, -vv)]' \
'-k[Disable TLS certificate verification for self-signed CTF targets]' \
'--insecure[Disable TLS certificate verification for self-signed CTF targets]' \
'-h[Print help]' \
'--help[Print help]' \
'-V[Print version]' \
'--version[Print version]' \
'::challenge -- Optional challenge ID, slug, or name:_default' \
&& ret=0
;;
(run)
_arguments "${_arguments_options[@]}" : \
'-c+[Filter by canonical or raw category]:CAT:_default' \
'--category=[Filter by canonical or raw category]:CAT:_default' \
'--model=[Override default solver model slug or alias]:MODEL:_default' \
'--scout-model=[Override default scout model slug or alias]:MODEL:_default' \
'--solvers=[Override parallel solver slots (1-4)]:N:_default' \
'--scouts=[Override scout count (0-4)]:M:_default' \
'--max-concurrent=[Maximum concurrent challenges]:N:_default' \
'--timeout=[Per-challenge wall-clock cap in seconds]:SECS:_default' \
'--max-attempts=[Maximum solver attempts per challenge]:N:_default' \
'--flag-format=[Explicit flag format regex override]:REGEX:_default' \
'-w+[Path to CTF workspace directory]:PATH:_files' \
'--workspace=[Path to CTF workspace directory]:PATH:_files' \
'--output=[Output format (human, json, ndjson, plain)]:output_format:(human json ndjson plain)' \
'--color=[Color output policy (auto, always, never)]:COLOR:(auto always never)' \
'--lang=[Display language (en, vi)]:LANG:(en vi)' \
'--proxy=[Proxy URL for outbound HTTP requests]:URL:_default' \
'--theme=[Override active UCS_ExOdia theme palette]:NAME:_default' \
'--ai-planner[Enable structured AI planner mode]' \
'--auto-submit[Automatically submit verified flags to the remote platform]' \
'(--output --ndjson --plain)--json[Emit structured JSON envelope to stdout]' \
'(--output --json --plain)--ndjson[Emit newline-delimited JSON to stdout]' \
'(--output --json --ndjson)--plain[Emit ANSI-free TSV to stdout]' \
'(-v --verbose)-q[Suppress non-essential diagnostics]' \
'(-v --verbose)--quiet[Suppress non-essential diagnostics]' \
'*-v[Increase diagnostic verbosity (-v, -vv)]' \
'*--verbose[Increase diagnostic verbosity (-v, -vv)]' \
'-k[Disable TLS certificate verification for self-signed CTF targets]' \
'--insecure[Disable TLS certificate verification for self-signed CTF targets]' \
'-h[Print help]' \
'--help[Print help]' \
'-V[Print version]' \
'--version[Print version]' \
'::challenge -- Optional challenge ID, slug, or name:_default' \
&& ret=0
;;
(status)
_arguments "${_arguments_options[@]}" : \
'--interval=[Refresh interval in seconds when --watch is set]:SECS:_default' \
'-w+[Path to CTF workspace directory]:PATH:_files' \
'--workspace=[Path to CTF workspace directory]:PATH:_files' \
'--output=[Output format (human, json, ndjson, plain)]:output_format:(human json ndjson plain)' \
'--color=[Color output policy (auto, always, never)]:COLOR:(auto always never)' \
'--lang=[Display language (en, vi)]:LANG:(en vi)' \
'--proxy=[Proxy URL for outbound HTTP requests]:URL:_default' \
'--theme=[Override active UCS_ExOdia theme palette]:NAME:_default' \
'--watch[Continuously refresh bot status]' \
'(--output --ndjson --plain)--json[Emit structured JSON envelope to stdout]' \
'(--output --json --plain)--ndjson[Emit newline-delimited JSON to stdout]' \
'(--output --json --ndjson)--plain[Emit ANSI-free TSV to stdout]' \
'(-v --verbose)-q[Suppress non-essential diagnostics]' \
'(-v --verbose)--quiet[Suppress non-essential diagnostics]' \
'*-v[Increase diagnostic verbosity (-v, -vv)]' \
'*--verbose[Increase diagnostic verbosity (-v, -vv)]' \
'-k[Disable TLS certificate verification for self-signed CTF targets]' \
'--insecure[Disable TLS certificate verification for self-signed CTF targets]' \
'-h[Print help]' \
'--help[Print help]' \
'-V[Print version]' \
'--version[Print version]' \
'::challenge -- Optional challenge ID, slug, or name:_default' \
&& ret=0
;;
(bus)
_arguments "${_arguments_options[@]}" : \
'--since-seq=[Show messages strictly after sequence number]:N:_default' \
'--slot=[Filter bus events by slot index]:K:_default' \
'--kind=[Filter bus events by message kind]:KIND:_default' \
'--lines=[Show at most N trailing matching events]:N:_default' \
'-w+[Path to CTF workspace directory]:PATH:_files' \
'--workspace=[Path to CTF workspace directory]:PATH:_files' \
'--output=[Output format (human, json, ndjson, plain)]:output_format:(human json ndjson plain)' \
'--color=[Color output policy (auto, always, never)]:COLOR:(auto always never)' \
'--lang=[Display language (en, vi)]:LANG:(en vi)' \
'--proxy=[Proxy URL for outbound HTTP requests]:URL:_default' \
'--theme=[Override active UCS_ExOdia theme palette]:NAME:_default' \
'--follow[Follow bus events in real time]' \
'(--output --ndjson --plain)--json[Emit structured JSON envelope to stdout]' \
'(--output --json --plain)--ndjson[Emit newline-delimited JSON to stdout]' \
'(--output --json --ndjson)--plain[Emit ANSI-free TSV to stdout]' \
'(-v --verbose)-q[Suppress non-essential diagnostics]' \
'(-v --verbose)--quiet[Suppress non-essential diagnostics]' \
'*-v[Increase diagnostic verbosity (-v, -vv)]' \
'*--verbose[Increase diagnostic verbosity (-v, -vv)]' \
'-k[Disable TLS certificate verification for self-signed CTF targets]' \
'--insecure[Disable TLS certificate verification for self-signed CTF targets]' \
'-h[Print help]' \
'--help[Print help]' \
'-V[Print version]' \
'--version[Print version]' \
':challenge -- Challenge ID, slug, or name:_default' \
&& ret=0
;;
(logs)
_arguments "${_arguments_options[@]}" : \
'--role=[Filter role (solver, scout, orchestrator)]:ROLE:_default' \
'--slot=[Filter slot or paired scout index]:K:_default' \
'--lines=[Number of trailing log lines to show]:N:_default' \
'-w+[Path to CTF workspace directory]:PATH:_files' \
'--workspace=[Path to CTF workspace directory]:PATH:_files' \
'--output=[Output format (human, json, ndjson, plain)]:output_format:(human json ndjson plain)' \
'--color=[Color output policy (auto, always, never)]:COLOR:(auto always never)' \
'--lang=[Display language (en, vi)]:LANG:(en vi)' \
'--proxy=[Proxy URL for outbound HTTP requests]:URL:_default' \
'--theme=[Override active UCS_ExOdia theme palette]:NAME:_default' \
'--raw[Emit raw scrubbed log lines in human output]' \
'--follow[Follow log output in real time]' \
'(--output --ndjson --plain)--json[Emit structured JSON envelope to stdout]' \
'(--output --json --plain)--ndjson[Emit newline-delimited JSON to stdout]' \
'(--output --json --ndjson)--plain[Emit ANSI-free TSV to stdout]' \
'(-v --verbose)-q[Suppress non-essential diagnostics]' \
'(-v --verbose)--quiet[Suppress non-essential diagnostics]' \
'*-v[Increase diagnostic verbosity (-v, -vv)]' \
'*--verbose[Increase diagnostic verbosity (-v, -vv)]' \
'-k[Disable TLS certificate verification for self-signed CTF targets]' \
'--insecure[Disable TLS certificate verification for self-signed CTF targets]' \
'-h[Print help]' \
'--help[Print help]' \
'-V[Print version]' \
'--version[Print version]' \
':challenge -- Challenge ID, slug, or name:_default' \
&& ret=0
;;
(stop)
_arguments "${_arguments_options[@]}" : \
'-w+[Path to CTF workspace directory]:PATH:_files' \
'--workspace=[Path to CTF workspace directory]:PATH:_files' \
'--output=[Output format (human, json, ndjson, plain)]:output_format:(human json ndjson plain)' \
'--color=[Color output policy (auto, always, never)]:COLOR:(auto always never)' \
'--lang=[Display language (en, vi)]:LANG:(en vi)' \
'--proxy=[Proxy URL for outbound HTTP requests]:URL:_default' \
'--theme=[Override active UCS_ExOdia theme palette]:NAME:_default' \
'--all[Stop orchestrator and all active bot workers]' \
'(--output --ndjson --plain)--json[Emit structured JSON envelope to stdout]' \
'(--output --json --plain)--ndjson[Emit newline-delimited JSON to stdout]' \
'(--output --json --ndjson)--plain[Emit ANSI-free TSV to stdout]' \
'(-v --verbose)-q[Suppress non-essential diagnostics]' \
'(-v --verbose)--quiet[Suppress non-essential diagnostics]' \
'*-v[Increase diagnostic verbosity (-v, -vv)]' \
'*--verbose[Increase diagnostic verbosity (-v, -vv)]' \
'-k[Disable TLS certificate verification for self-signed CTF targets]' \
'--insecure[Disable TLS certificate verification for self-signed CTF targets]' \
'-h[Print help]' \
'--help[Print help]' \
'-V[Print version]' \
'--version[Print version]' \
'::challenge -- Optional challenge ID, slug, or name:_default' \
&& ret=0
;;
(help)
_arguments "${_arguments_options[@]}" : \
":: :_ctf__subcmd__bot__subcmd__help_commands" \
"*::: :->help" \
&& ret=0

    case $state in
    (help)
        words=($line[1] "${words[@]}")
        (( CURRENT += 1 ))
        curcontext="${curcontext%:*:*}:ctf-bot-help-command-$line[1]:"
        case $line[1] in
            (models)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(plan)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(run)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(status)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(bus)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(logs)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(stop)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(help)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
        esac
    ;;
esac
;;
        esac
    ;;
esac
;;
(mcp)
_arguments "${_arguments_options[@]}" : \
'--token=[HMAC-scoped MCP session token]:TOKEN:_default' \
'--challenge=[Restrict MCP scope to a single challenge]:CHALLENGE:_default' \
'-w+[Path to CTF workspace directory]:PATH:_files' \
'--workspace=[Path to CTF workspace directory]:PATH:_files' \
'--output=[Output format (human, json, ndjson, plain)]:output_format:(human json ndjson plain)' \
'--color=[Color output policy (auto, always, never)]:COLOR:(auto always never)' \
'--lang=[Display language (en, vi)]:LANG:(en vi)' \
'--proxy=[Proxy URL for outbound HTTP requests]:URL:_default' \
'--theme=[Override active UCS_ExOdia theme palette]:NAME:_default' \
'(--output --ndjson --plain)--json[Emit structured JSON envelope to stdout]' \
'(--output --json --plain)--ndjson[Emit newline-delimited JSON to stdout]' \
'(--output --json --ndjson)--plain[Emit ANSI-free TSV to stdout]' \
'(-v --verbose)-q[Suppress non-essential diagnostics]' \
'(-v --verbose)--quiet[Suppress non-essential diagnostics]' \
'*-v[Increase diagnostic verbosity (-v, -vv)]' \
'*--verbose[Increase diagnostic verbosity (-v, -vv)]' \
'-k[Disable TLS certificate verification for self-signed CTF targets]' \
'--insecure[Disable TLS certificate verification for self-signed CTF targets]' \
'-h[Print help]' \
'--help[Print help]' \
'-V[Print version]' \
'--version[Print version]' \
&& ret=0
;;
(bridge)
_arguments "${_arguments_options[@]}" : \
'--port=[Loopback WebSocket port override]:PORT:_default' \
'-w+[Path to CTF workspace directory]:PATH:_files' \
'--workspace=[Path to CTF workspace directory]:PATH:_files' \
'--output=[Output format (human, json, ndjson, plain)]:output_format:(human json ndjson plain)' \
'--color=[Color output policy (auto, always, never)]:COLOR:(auto always never)' \
'--lang=[Display language (en, vi)]:LANG:(en vi)' \
'--proxy=[Proxy URL for outbound HTTP requests]:URL:_default' \
'--theme=[Override active UCS_ExOdia theme palette]:NAME:_default' \
'(--output --ndjson --plain)--json[Emit structured JSON envelope to stdout]' \
'(--output --json --plain)--ndjson[Emit newline-delimited JSON to stdout]' \
'(--output --json --ndjson)--plain[Emit ANSI-free TSV to stdout]' \
'(-v --verbose)-q[Suppress non-essential diagnostics]' \
'(-v --verbose)--quiet[Suppress non-essential diagnostics]' \
'*-v[Increase diagnostic verbosity (-v, -vv)]' \
'*--verbose[Increase diagnostic verbosity (-v, -vv)]' \
'-k[Disable TLS certificate verification for self-signed CTF targets]' \
'--insecure[Disable TLS certificate verification for self-signed CTF targets]' \
'-h[Print help]' \
'--help[Print help]' \
'-V[Print version]' \
'--version[Print version]' \
':action -- Action\: start, status, stop:_default' \
&& ret=0
;;
(tui)
_arguments "${_arguments_options[@]}" : \
'-w+[Path to CTF workspace directory]:PATH:_files' \
'--workspace=[Path to CTF workspace directory]:PATH:_files' \
'--output=[Output format (human, json, ndjson, plain)]:output_format:(human json ndjson plain)' \
'--color=[Color output policy (auto, always, never)]:COLOR:(auto always never)' \
'--lang=[Display language (en, vi)]:LANG:(en vi)' \
'--proxy=[Proxy URL for outbound HTTP requests]:URL:_default' \
'--theme=[Override active UCS_ExOdia theme palette]:NAME:_default' \
'(--output --ndjson --plain)--json[Emit structured JSON envelope to stdout]' \
'(--output --json --plain)--ndjson[Emit newline-delimited JSON to stdout]' \
'(--output --json --ndjson)--plain[Emit ANSI-free TSV to stdout]' \
'(-v --verbose)-q[Suppress non-essential diagnostics]' \
'(-v --verbose)--quiet[Suppress non-essential diagnostics]' \
'*-v[Increase diagnostic verbosity (-v, -vv)]' \
'*--verbose[Increase diagnostic verbosity (-v, -vv)]' \
'-k[Disable TLS certificate verification for self-signed CTF targets]' \
'--insecure[Disable TLS certificate verification for self-signed CTF targets]' \
'-h[Print help]' \
'--help[Print help]' \
'-V[Print version]' \
'--version[Print version]' \
&& ret=0
;;
(config)
_arguments "${_arguments_options[@]}" : \
'-w+[Path to CTF workspace directory]:PATH:_files' \
'--workspace=[Path to CTF workspace directory]:PATH:_files' \
'--output=[Output format (human, json, ndjson, plain)]:output_format:(human json ndjson plain)' \
'--color=[Color output policy (auto, always, never)]:COLOR:(auto always never)' \
'--lang=[Display language (en, vi)]:LANG:(en vi)' \
'--proxy=[Proxy URL for outbound HTTP requests]:URL:_default' \
'--theme=[Override active UCS_ExOdia theme palette]:NAME:_default' \
'(--output --ndjson --plain)--json[Emit structured JSON envelope to stdout]' \
'(--output --json --plain)--ndjson[Emit newline-delimited JSON to stdout]' \
'(--output --json --ndjson)--plain[Emit ANSI-free TSV to stdout]' \
'(-v --verbose)-q[Suppress non-essential diagnostics]' \
'(-v --verbose)--quiet[Suppress non-essential diagnostics]' \
'*-v[Increase diagnostic verbosity (-v, -vv)]' \
'*--verbose[Increase diagnostic verbosity (-v, -vv)]' \
'-k[Disable TLS certificate verification for self-signed CTF targets]' \
'--insecure[Disable TLS certificate verification for self-signed CTF targets]' \
'-h[Print help]' \
'--help[Print help]' \
'-V[Print version]' \
'--version[Print version]' \
':action -- Action\: show, get, set, path:_default' \
'::key -- Configuration key (domain.field):_default' \
'::value -- Configuration value:_default' \
&& ret=0
;;
(completions)
_arguments "${_arguments_options[@]}" : \
'-w+[Path to CTF workspace directory]:PATH:_files' \
'--workspace=[Path to CTF workspace directory]:PATH:_files' \
'--output=[Output format (human, json, ndjson, plain)]:output_format:(human json ndjson plain)' \
'--color=[Color output policy (auto, always, never)]:COLOR:(auto always never)' \
'--lang=[Display language (en, vi)]:LANG:(en vi)' \
'--proxy=[Proxy URL for outbound HTTP requests]:URL:_default' \
'--theme=[Override active UCS_ExOdia theme palette]:NAME:_default' \
'(--output --ndjson --plain)--json[Emit structured JSON envelope to stdout]' \
'(--output --json --plain)--ndjson[Emit newline-delimited JSON to stdout]' \
'(--output --json --ndjson)--plain[Emit ANSI-free TSV to stdout]' \
'(-v --verbose)-q[Suppress non-essential diagnostics]' \
'(-v --verbose)--quiet[Suppress non-essential diagnostics]' \
'*-v[Increase diagnostic verbosity (-v, -vv)]' \
'*--verbose[Increase diagnostic verbosity (-v, -vv)]' \
'-k[Disable TLS certificate verification for self-signed CTF targets]' \
'--insecure[Disable TLS certificate verification for self-signed CTF targets]' \
'-h[Print help]' \
'--help[Print help]' \
'-V[Print version]' \
'--version[Print version]' \
':shell -- Target shell:(bash elvish fish powershell zsh)' \
&& ret=0
;;
(themes)
_arguments "${_arguments_options[@]}" : \
'--set=[Set default theme palette in global config]:NAME:_default' \
'-w+[Path to CTF workspace directory]:PATH:_files' \
'--workspace=[Path to CTF workspace directory]:PATH:_files' \
'--output=[Output format (human, json, ndjson, plain)]:output_format:(human json ndjson plain)' \
'--color=[Color output policy (auto, always, never)]:COLOR:(auto always never)' \
'--lang=[Display language (en, vi)]:LANG:(en vi)' \
'--proxy=[Proxy URL for outbound HTTP requests]:URL:_default' \
'--theme=[Override active UCS_ExOdia theme palette]:NAME:_default' \
'(--output --ndjson --plain)--json[Emit structured JSON envelope to stdout]' \
'(--output --json --plain)--ndjson[Emit newline-delimited JSON to stdout]' \
'(--output --json --ndjson)--plain[Emit ANSI-free TSV to stdout]' \
'(-v --verbose)-q[Suppress non-essential diagnostics]' \
'(-v --verbose)--quiet[Suppress non-essential diagnostics]' \
'*-v[Increase diagnostic verbosity (-v, -vv)]' \
'*--verbose[Increase diagnostic verbosity (-v, -vv)]' \
'-k[Disable TLS certificate verification for self-signed CTF targets]' \
'--insecure[Disable TLS certificate verification for self-signed CTF targets]' \
'-h[Print help]' \
'--help[Print help]' \
'-V[Print version]' \
'--version[Print version]' \
&& ret=0
;;
(help)
_arguments "${_arguments_options[@]}" : \
":: :_ctf__subcmd__help_commands" \
"*::: :->help" \
&& ret=0

    case $state in
    (help)
        words=($line[1] "${words[@]}")
        (( CURRENT += 1 ))
        curcontext="${curcontext%:*:*}:ctf-help-command-$line[1]:"
        case $line[1] in
            (doctor)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(pull)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(status)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(submit)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(hoard)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(watch)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(instance)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(rank)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(triage)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(search)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(storage)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(git)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(bot)
_arguments "${_arguments_options[@]}" : \
":: :_ctf__subcmd__help__subcmd__bot_commands" \
"*::: :->bot" \
&& ret=0

    case $state in
    (bot)
        words=($line[1] "${words[@]}")
        (( CURRENT += 1 ))
        curcontext="${curcontext%:*:*}:ctf-help-bot-command-$line[1]:"
        case $line[1] in
            (models)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(plan)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(run)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(status)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(bus)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(logs)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(stop)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
        esac
    ;;
esac
;;
(mcp)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(bridge)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(tui)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(config)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(completions)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(themes)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
(help)
_arguments "${_arguments_options[@]}" : \
&& ret=0
;;
        esac
    ;;
esac
;;
        esac
    ;;
esac
}

(( $+functions[_ctf_commands] )) ||
_ctf_commands() {
    local commands; commands=(
'doctor:Run runtime environment or live platform health diagnostics' \
'pull:Detect platform, pull challenges, download attachments, and build workspace' \
'status:Show workspace challenge status and solve progress' \
'submit:Submit a flag to the remote CTF platform' \
'hoard:Manage locally hoarded flags in workspace vault' \
'watch:Monitor live contest notices, solves, and container keepalive' \
'instance:Control dynamic challenge instances (start, stop, extend, status)' \
'rank:Fetch and display live contest scoreboard' \
'triage:Inspect or rerun automated challenge triage reports' \
'search:Search workspace metadata and files' \
'storage:Audit disk usage, archive, export, or clean workspace storage' \
'git:Manage workspace Git repository (init, status, checkpoint, sync, finish)' \
'bot:Control autonomous agy bot orchestration, planning, status, bus, and logs' \
'mcp:Start the native stdio JSON-RPC 2.0 MCP server' \
'bridge:Control the Split-Plane browser bridge daemon' \
'tui:Launch the interactive 6-tab UCS_ExOdia terminal cockpit' \
'config:Inspect or update layered TOML configuration' \
'completions:Generate shell completion script' \
'themes:List or switch between the 10 UCS_ExOdia theme palettes' \
'help:Print this message or the help of the given subcommand(s)' \
    )
    _describe -t commands 'ctf commands' commands "$@"
}
(( $+functions[_ctf__subcmd__bot_commands] )) ||
_ctf__subcmd__bot_commands() {
    local commands; commands=(
'models:List supported agy bot models, aliases, and escalation ladder' \
'plan:Render and write worker task.md and scout_task.md plans' \
'run:Run autonomous agy multi-slot solver/scout bot orchestrator' \
'status:Inspect bot orchestrator state, paired workers, and category telemetry' \
'bus:Inspect or tail worker-scout coordination bus events' \
'logs:Inspect or tail scrubbed worker solver/scout/orchestrator logs' \
'stop:Gracefully stop active bot orchestrator or worker processes' \
'help:Print this message or the help of the given subcommand(s)' \
    )
    _describe -t commands 'ctf bot commands' commands "$@"
}
(( $+functions[_ctf__subcmd__bot__subcmd__bus_commands] )) ||
_ctf__subcmd__bot__subcmd__bus_commands() {
    local commands; commands=()
    _describe -t commands 'ctf bot bus commands' commands "$@"
}
(( $+functions[_ctf__subcmd__bot__subcmd__help_commands] )) ||
_ctf__subcmd__bot__subcmd__help_commands() {
    local commands; commands=(
'models:List supported agy bot models, aliases, and escalation ladder' \
'plan:Render and write worker task.md and scout_task.md plans' \
'run:Run autonomous agy multi-slot solver/scout bot orchestrator' \
'status:Inspect bot orchestrator state, paired workers, and category telemetry' \
'bus:Inspect or tail worker-scout coordination bus events' \
'logs:Inspect or tail scrubbed worker solver/scout/orchestrator logs' \
'stop:Gracefully stop active bot orchestrator or worker processes' \
'help:Print this message or the help of the given subcommand(s)' \
    )
    _describe -t commands 'ctf bot help commands' commands "$@"
}
(( $+functions[_ctf__subcmd__bot__subcmd__help__subcmd__bus_commands] )) ||
_ctf__subcmd__bot__subcmd__help__subcmd__bus_commands() {
    local commands; commands=()
    _describe -t commands 'ctf bot help bus commands' commands "$@"
}
(( $+functions[_ctf__subcmd__bot__subcmd__help__subcmd__help_commands] )) ||
_ctf__subcmd__bot__subcmd__help__subcmd__help_commands() {
    local commands; commands=()
    _describe -t commands 'ctf bot help help commands' commands "$@"
}
(( $+functions[_ctf__subcmd__bot__subcmd__help__subcmd__logs_commands] )) ||
_ctf__subcmd__bot__subcmd__help__subcmd__logs_commands() {
    local commands; commands=()
    _describe -t commands 'ctf bot help logs commands' commands "$@"
}
(( $+functions[_ctf__subcmd__bot__subcmd__help__subcmd__models_commands] )) ||
_ctf__subcmd__bot__subcmd__help__subcmd__models_commands() {
    local commands; commands=()
    _describe -t commands 'ctf bot help models commands' commands "$@"
}
(( $+functions[_ctf__subcmd__bot__subcmd__help__subcmd__plan_commands] )) ||
_ctf__subcmd__bot__subcmd__help__subcmd__plan_commands() {
    local commands; commands=()
    _describe -t commands 'ctf bot help plan commands' commands "$@"
}
(( $+functions[_ctf__subcmd__bot__subcmd__help__subcmd__run_commands] )) ||
_ctf__subcmd__bot__subcmd__help__subcmd__run_commands() {
    local commands; commands=()
    _describe -t commands 'ctf bot help run commands' commands "$@"
}
(( $+functions[_ctf__subcmd__bot__subcmd__help__subcmd__status_commands] )) ||
_ctf__subcmd__bot__subcmd__help__subcmd__status_commands() {
    local commands; commands=()
    _describe -t commands 'ctf bot help status commands' commands "$@"
}
(( $+functions[_ctf__subcmd__bot__subcmd__help__subcmd__stop_commands] )) ||
_ctf__subcmd__bot__subcmd__help__subcmd__stop_commands() {
    local commands; commands=()
    _describe -t commands 'ctf bot help stop commands' commands "$@"
}
(( $+functions[_ctf__subcmd__bot__subcmd__logs_commands] )) ||
_ctf__subcmd__bot__subcmd__logs_commands() {
    local commands; commands=()
    _describe -t commands 'ctf bot logs commands' commands "$@"
}
(( $+functions[_ctf__subcmd__bot__subcmd__models_commands] )) ||
_ctf__subcmd__bot__subcmd__models_commands() {
    local commands; commands=()
    _describe -t commands 'ctf bot models commands' commands "$@"
}
(( $+functions[_ctf__subcmd__bot__subcmd__plan_commands] )) ||
_ctf__subcmd__bot__subcmd__plan_commands() {
    local commands; commands=()
    _describe -t commands 'ctf bot plan commands' commands "$@"
}
(( $+functions[_ctf__subcmd__bot__subcmd__run_commands] )) ||
_ctf__subcmd__bot__subcmd__run_commands() {
    local commands; commands=()
    _describe -t commands 'ctf bot run commands' commands "$@"
}
(( $+functions[_ctf__subcmd__bot__subcmd__status_commands] )) ||
_ctf__subcmd__bot__subcmd__status_commands() {
    local commands; commands=()
    _describe -t commands 'ctf bot status commands' commands "$@"
}
(( $+functions[_ctf__subcmd__bot__subcmd__stop_commands] )) ||
_ctf__subcmd__bot__subcmd__stop_commands() {
    local commands; commands=()
    _describe -t commands 'ctf bot stop commands' commands "$@"
}
(( $+functions[_ctf__subcmd__bridge_commands] )) ||
_ctf__subcmd__bridge_commands() {
    local commands; commands=()
    _describe -t commands 'ctf bridge commands' commands "$@"
}
(( $+functions[_ctf__subcmd__completions_commands] )) ||
_ctf__subcmd__completions_commands() {
    local commands; commands=()
    _describe -t commands 'ctf completions commands' commands "$@"
}
(( $+functions[_ctf__subcmd__config_commands] )) ||
_ctf__subcmd__config_commands() {
    local commands; commands=()
    _describe -t commands 'ctf config commands' commands "$@"
}
(( $+functions[_ctf__subcmd__doctor_commands] )) ||
_ctf__subcmd__doctor_commands() {
    local commands; commands=()
    _describe -t commands 'ctf doctor commands' commands "$@"
}
(( $+functions[_ctf__subcmd__git_commands] )) ||
_ctf__subcmd__git_commands() {
    local commands; commands=()
    _describe -t commands 'ctf git commands' commands "$@"
}
(( $+functions[_ctf__subcmd__help_commands] )) ||
_ctf__subcmd__help_commands() {
    local commands; commands=(
'doctor:Run runtime environment or live platform health diagnostics' \
'pull:Detect platform, pull challenges, download attachments, and build workspace' \
'status:Show workspace challenge status and solve progress' \
'submit:Submit a flag to the remote CTF platform' \
'hoard:Manage locally hoarded flags in workspace vault' \
'watch:Monitor live contest notices, solves, and container keepalive' \
'instance:Control dynamic challenge instances (start, stop, extend, status)' \
'rank:Fetch and display live contest scoreboard' \
'triage:Inspect or rerun automated challenge triage reports' \
'search:Search workspace metadata and files' \
'storage:Audit disk usage, archive, export, or clean workspace storage' \
'git:Manage workspace Git repository (init, status, checkpoint, sync, finish)' \
'bot:Control autonomous agy bot orchestration, planning, status, bus, and logs' \
'mcp:Start the native stdio JSON-RPC 2.0 MCP server' \
'bridge:Control the Split-Plane browser bridge daemon' \
'tui:Launch the interactive 6-tab UCS_ExOdia terminal cockpit' \
'config:Inspect or update layered TOML configuration' \
'completions:Generate shell completion script' \
'themes:List or switch between the 10 UCS_ExOdia theme palettes' \
'help:Print this message or the help of the given subcommand(s)' \
    )
    _describe -t commands 'ctf help commands' commands "$@"
}
(( $+functions[_ctf__subcmd__help__subcmd__bot_commands] )) ||
_ctf__subcmd__help__subcmd__bot_commands() {
    local commands; commands=(
'models:List supported agy bot models, aliases, and escalation ladder' \
'plan:Render and write worker task.md and scout_task.md plans' \
'run:Run autonomous agy multi-slot solver/scout bot orchestrator' \
'status:Inspect bot orchestrator state, paired workers, and category telemetry' \
'bus:Inspect or tail worker-scout coordination bus events' \
'logs:Inspect or tail scrubbed worker solver/scout/orchestrator logs' \
'stop:Gracefully stop active bot orchestrator or worker processes' \
    )
    _describe -t commands 'ctf help bot commands' commands "$@"
}
(( $+functions[_ctf__subcmd__help__subcmd__bot__subcmd__bus_commands] )) ||
_ctf__subcmd__help__subcmd__bot__subcmd__bus_commands() {
    local commands; commands=()
    _describe -t commands 'ctf help bot bus commands' commands "$@"
}
(( $+functions[_ctf__subcmd__help__subcmd__bot__subcmd__logs_commands] )) ||
_ctf__subcmd__help__subcmd__bot__subcmd__logs_commands() {
    local commands; commands=()
    _describe -t commands 'ctf help bot logs commands' commands "$@"
}
(( $+functions[_ctf__subcmd__help__subcmd__bot__subcmd__models_commands] )) ||
_ctf__subcmd__help__subcmd__bot__subcmd__models_commands() {
    local commands; commands=()
    _describe -t commands 'ctf help bot models commands' commands "$@"
}
(( $+functions[_ctf__subcmd__help__subcmd__bot__subcmd__plan_commands] )) ||
_ctf__subcmd__help__subcmd__bot__subcmd__plan_commands() {
    local commands; commands=()
    _describe -t commands 'ctf help bot plan commands' commands "$@"
}
(( $+functions[_ctf__subcmd__help__subcmd__bot__subcmd__run_commands] )) ||
_ctf__subcmd__help__subcmd__bot__subcmd__run_commands() {
    local commands; commands=()
    _describe -t commands 'ctf help bot run commands' commands "$@"
}
(( $+functions[_ctf__subcmd__help__subcmd__bot__subcmd__status_commands] )) ||
_ctf__subcmd__help__subcmd__bot__subcmd__status_commands() {
    local commands; commands=()
    _describe -t commands 'ctf help bot status commands' commands "$@"
}
(( $+functions[_ctf__subcmd__help__subcmd__bot__subcmd__stop_commands] )) ||
_ctf__subcmd__help__subcmd__bot__subcmd__stop_commands() {
    local commands; commands=()
    _describe -t commands 'ctf help bot stop commands' commands "$@"
}
(( $+functions[_ctf__subcmd__help__subcmd__bridge_commands] )) ||
_ctf__subcmd__help__subcmd__bridge_commands() {
    local commands; commands=()
    _describe -t commands 'ctf help bridge commands' commands "$@"
}
(( $+functions[_ctf__subcmd__help__subcmd__completions_commands] )) ||
_ctf__subcmd__help__subcmd__completions_commands() {
    local commands; commands=()
    _describe -t commands 'ctf help completions commands' commands "$@"
}
(( $+functions[_ctf__subcmd__help__subcmd__config_commands] )) ||
_ctf__subcmd__help__subcmd__config_commands() {
    local commands; commands=()
    _describe -t commands 'ctf help config commands' commands "$@"
}
(( $+functions[_ctf__subcmd__help__subcmd__doctor_commands] )) ||
_ctf__subcmd__help__subcmd__doctor_commands() {
    local commands; commands=()
    _describe -t commands 'ctf help doctor commands' commands "$@"
}
(( $+functions[_ctf__subcmd__help__subcmd__git_commands] )) ||
_ctf__subcmd__help__subcmd__git_commands() {
    local commands; commands=()
    _describe -t commands 'ctf help git commands' commands "$@"
}
(( $+functions[_ctf__subcmd__help__subcmd__help_commands] )) ||
_ctf__subcmd__help__subcmd__help_commands() {
    local commands; commands=()
    _describe -t commands 'ctf help help commands' commands "$@"
}
(( $+functions[_ctf__subcmd__help__subcmd__hoard_commands] )) ||
_ctf__subcmd__help__subcmd__hoard_commands() {
    local commands; commands=()
    _describe -t commands 'ctf help hoard commands' commands "$@"
}
(( $+functions[_ctf__subcmd__help__subcmd__instance_commands] )) ||
_ctf__subcmd__help__subcmd__instance_commands() {
    local commands; commands=()
    _describe -t commands 'ctf help instance commands' commands "$@"
}
(( $+functions[_ctf__subcmd__help__subcmd__mcp_commands] )) ||
_ctf__subcmd__help__subcmd__mcp_commands() {
    local commands; commands=()
    _describe -t commands 'ctf help mcp commands' commands "$@"
}
(( $+functions[_ctf__subcmd__help__subcmd__pull_commands] )) ||
_ctf__subcmd__help__subcmd__pull_commands() {
    local commands; commands=()
    _describe -t commands 'ctf help pull commands' commands "$@"
}
(( $+functions[_ctf__subcmd__help__subcmd__rank_commands] )) ||
_ctf__subcmd__help__subcmd__rank_commands() {
    local commands; commands=()
    _describe -t commands 'ctf help rank commands' commands "$@"
}
(( $+functions[_ctf__subcmd__help__subcmd__search_commands] )) ||
_ctf__subcmd__help__subcmd__search_commands() {
    local commands; commands=()
    _describe -t commands 'ctf help search commands' commands "$@"
}
(( $+functions[_ctf__subcmd__help__subcmd__status_commands] )) ||
_ctf__subcmd__help__subcmd__status_commands() {
    local commands; commands=()
    _describe -t commands 'ctf help status commands' commands "$@"
}
(( $+functions[_ctf__subcmd__help__subcmd__storage_commands] )) ||
_ctf__subcmd__help__subcmd__storage_commands() {
    local commands; commands=()
    _describe -t commands 'ctf help storage commands' commands "$@"
}
(( $+functions[_ctf__subcmd__help__subcmd__submit_commands] )) ||
_ctf__subcmd__help__subcmd__submit_commands() {
    local commands; commands=()
    _describe -t commands 'ctf help submit commands' commands "$@"
}
(( $+functions[_ctf__subcmd__help__subcmd__themes_commands] )) ||
_ctf__subcmd__help__subcmd__themes_commands() {
    local commands; commands=()
    _describe -t commands 'ctf help themes commands' commands "$@"
}
(( $+functions[_ctf__subcmd__help__subcmd__triage_commands] )) ||
_ctf__subcmd__help__subcmd__triage_commands() {
    local commands; commands=()
    _describe -t commands 'ctf help triage commands' commands "$@"
}
(( $+functions[_ctf__subcmd__help__subcmd__tui_commands] )) ||
_ctf__subcmd__help__subcmd__tui_commands() {
    local commands; commands=()
    _describe -t commands 'ctf help tui commands' commands "$@"
}
(( $+functions[_ctf__subcmd__help__subcmd__watch_commands] )) ||
_ctf__subcmd__help__subcmd__watch_commands() {
    local commands; commands=()
    _describe -t commands 'ctf help watch commands' commands "$@"
}
(( $+functions[_ctf__subcmd__hoard_commands] )) ||
_ctf__subcmd__hoard_commands() {
    local commands; commands=()
    _describe -t commands 'ctf hoard commands' commands "$@"
}
(( $+functions[_ctf__subcmd__instance_commands] )) ||
_ctf__subcmd__instance_commands() {
    local commands; commands=()
    _describe -t commands 'ctf instance commands' commands "$@"
}
(( $+functions[_ctf__subcmd__mcp_commands] )) ||
_ctf__subcmd__mcp_commands() {
    local commands; commands=()
    _describe -t commands 'ctf mcp commands' commands "$@"
}
(( $+functions[_ctf__subcmd__pull_commands] )) ||
_ctf__subcmd__pull_commands() {
    local commands; commands=()
    _describe -t commands 'ctf pull commands' commands "$@"
}
(( $+functions[_ctf__subcmd__rank_commands] )) ||
_ctf__subcmd__rank_commands() {
    local commands; commands=()
    _describe -t commands 'ctf rank commands' commands "$@"
}
(( $+functions[_ctf__subcmd__search_commands] )) ||
_ctf__subcmd__search_commands() {
    local commands; commands=()
    _describe -t commands 'ctf search commands' commands "$@"
}
(( $+functions[_ctf__subcmd__status_commands] )) ||
_ctf__subcmd__status_commands() {
    local commands; commands=()
    _describe -t commands 'ctf status commands' commands "$@"
}
(( $+functions[_ctf__subcmd__storage_commands] )) ||
_ctf__subcmd__storage_commands() {
    local commands; commands=()
    _describe -t commands 'ctf storage commands' commands "$@"
}
(( $+functions[_ctf__subcmd__submit_commands] )) ||
_ctf__subcmd__submit_commands() {
    local commands; commands=()
    _describe -t commands 'ctf submit commands' commands "$@"
}
(( $+functions[_ctf__subcmd__themes_commands] )) ||
_ctf__subcmd__themes_commands() {
    local commands; commands=()
    _describe -t commands 'ctf themes commands' commands "$@"
}
(( $+functions[_ctf__subcmd__triage_commands] )) ||
_ctf__subcmd__triage_commands() {
    local commands; commands=()
    _describe -t commands 'ctf triage commands' commands "$@"
}
(( $+functions[_ctf__subcmd__tui_commands] )) ||
_ctf__subcmd__tui_commands() {
    local commands; commands=()
    _describe -t commands 'ctf tui commands' commands "$@"
}
(( $+functions[_ctf__subcmd__watch_commands] )) ||
_ctf__subcmd__watch_commands() {
    local commands; commands=()
    _describe -t commands 'ctf watch commands' commands "$@"
}

if [ "$funcstack[1]" = "_ctf" ]; then
    _ctf "$@"
else
    compdef _ctf ctf
fi
