```sh
local_value=ok
printf "%s\n" "$local_value" "${EXTERNAL:-default}" "$BASH_VERSION" "$1"
```
