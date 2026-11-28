#!/bin/bash
#
# Bash completion script for zanhole-FTL
#
# This completion script provides tab completion for zanhole-FTL CLI flags and commands.
# It uses the `zanhole-FTL --complete` command to generate the completion options.
_complete_FTL() { mapfile -t COMPREPLY < <(zanhole-FTL --complete "${COMP_WORDS[@]}"); }

complete -F _complete_FTL zanhole-FTL
