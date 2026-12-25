"""Attempt a private allocation at each generation of a subprocess tree."""
import resource
import subprocess
import sys

if __name__ == "__main__":
    depth = int(sys.argv[1])
    print(*resource.getrlimit(resource.RLIMIT_DATA), flush=True)
    if depth:
        try:
            bytearray(64 << 20)
        except MemoryError:
            print("limited", flush=True)
        subprocess.run([sys.executable, "-I", __file__, str(depth - 1)], check=True)
