#!/bin/sh
set -eu

if [ -z "${VIRTUAL_ENV:-}" ] || [ ! -x "${VIRTUAL_ENV}/bin/python" ]; then
    printf '%s\n' 'Activate the Python virtual environment containing PanicReset first.' >&2
    exit 1
fi

"${VIRTUAL_ENV}/bin/python" -m pip uninstall -y panicreset
printf '%s\n' 'PanicReset package removed from the active virtual environment.'
printf '%s\n' 'User configuration and encrypted data were left untouched.'
