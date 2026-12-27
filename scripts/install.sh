#!/bin/sh
set -eu

if [ -z "${VIRTUAL_ENV:-}" ] || [ ! -x "${VIRTUAL_ENV}/bin/python" ]; then
    printf '%s\n' 'Activate a Python virtual environment before running this script.' >&2
    exit 1
fi

project_root=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
if ! "${VIRTUAL_ENV}/bin/python" -c 'import setuptools, wheel' >/dev/null 2>&1; then
    printf '%s\n' 'Install the build backend first: python -m pip install setuptools wheel' >&2
    exit 1
fi
"${VIRTUAL_ENV}/bin/python" -m pip install --no-build-isolation "$project_root"
printf '%s\n' 'PanicReset installed in the active virtual environment.'
printf '%s\n' 'No PAM, system service, or host authentication files were changed.'
