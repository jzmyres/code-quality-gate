#!/bin/bash
{
    exec {BASH_XTRACEFD}>&2
    qg_trace_start=$PWD
    PS4=$'+qg\t${qg_trace_start}\t${PWD}\t${0}\t${BASH_SOURCE[0]:-}\t${LINENO}\t${FUNCNAME[0]:-}\t'
    set -x
} 2>>"${BASH_SOURCE[0]%/*}/shell-xtrace.log"
