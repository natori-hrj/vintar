package cli

import (
	"fmt"
	"strings"
)

func runCompletion(i invocation, args []string) int {
	fs := i.flags()
	if code, stop := i.parse(fs, args, 1); stop {
		return code
	}
	var names []string
	for _, cmd := range commands() {
		names = append(names, cmd.name)
	}
	words := strings.Join(names, " ")
	var script string
	switch fs.Arg(0) {
	case "bash":
		script = fmt.Sprintf(`_vintar_complete() {
    local choices="%s"
    if (( COMP_CWORD == 2 )) && [[ ${COMP_WORDS[1]} == http ]]; then
        choices=send
    elif (( COMP_CWORD == 2 )) && [[ ${COMP_WORDS[1]} == sqli ]]; then
        choices="generate verify"
    elif (( COMP_CWORD == 2 )) && [[ ${COMP_WORDS[1]} == authz ]]; then
        choices=verify
    elif (( COMP_CWORD != 1 )); then
        return
    fi
    COMPREPLY=($(compgen -W "$choices" -- "${COMP_WORDS[COMP_CWORD]}"))
}
complete -o default -F _vintar_complete vintar
`, words)
	case "zsh":
		script = fmt.Sprintf(`_vintar_complete() {
    if (( CURRENT == 2 )); then
        compadd -- %s
    elif (( CURRENT == 3 )) && [[ $words[2] == http ]]; then
        compadd -- send
    elif (( CURRENT == 3 )) && [[ $words[2] == sqli ]]; then
        compadd -- generate verify
    elif (( CURRENT == 3 )) && [[ $words[2] == authz ]]; then
        compadd -- verify
    else
        _files
    fi
}
compdef _vintar_complete vintar
`, words)
	case "fish":
		script = fmt.Sprintf(`complete -c vintar -n '__fish_use_subcommand' -a '%s'
complete -c vintar -n '__fish_seen_subcommand_from http' -a send
complete -c vintar -n '__fish_seen_subcommand_from sqli; and not __fish_seen_subcommand_from generate verify' -a 'generate verify'
complete -c vintar -n '__fish_seen_subcommand_from authz; and not __fish_seen_subcommand_from verify' -a verify
`, words)
	case "powershell", "pwsh":
		script = fmt.Sprintf(`Register-ArgumentCompleter -Native -CommandName vintar -ScriptBlock {
    param($wordToComplete, $commandAst, $cursorPosition)
    $choices = '%s' -split ' '
    $words = $commandAst.CommandElements
    if ($words.Count -ge 2 -and $words[1].Extent.EndOffset -lt $cursorPosition) {
        if ($words.Count -gt 3 -or ($words.Count -eq 3 -and $words[2].Extent.EndOffset -lt $cursorPosition)) { return }
        if ($words[1].Extent.Text -eq 'http') {
            $choices = @('send')
        } elseif ($words[1].Extent.Text -eq 'sqli') {
            $choices = @('generate', 'verify')
        } elseif ($words[1].Extent.Text -eq 'authz') {
            $choices = @('verify')
        } else {
            return
        }
    }
    foreach ($choice in $choices) {
        if ($choice.StartsWith($wordToComplete, [StringComparison]::Ordinal)) {
            [System.Management.Automation.CompletionResult]::new($choice, $choice, 'ParameterValue', $choice)
        }
    }
}
`, words)
	default:
		return diagnostic(i.stderr, badInput, "choose bash, zsh, fish, or powershell")
	}
	return writeText(i.stdout, i.stderr, script, 0)
}
