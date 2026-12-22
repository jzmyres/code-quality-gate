```python
import os
import subprocess
os.getenv("NAMED")
os.getenv(dynamic_name)
os.environ["KEY"]
os.environ[computed]
subprocess.run([], env={"CHILD": "value"})
subprocess.run([], env=os.environ)
subprocess.run([], env=os.environ.copy())
```
