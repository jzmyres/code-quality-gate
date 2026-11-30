```sh
declare -rx DECLARED=ok
declare -x -- 'QUOTED_DECLARED=ok'
declare -p DECLARED
declare +x UNEXPORTED=ok
```
