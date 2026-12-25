"""Checks that the local Ollama model is answering and finding things."""
import time

import extract as x

TEXT = ("I am Meena Test, the victim. A man called Ravi Demo, who goes by RD Boss, "
        "asked me to install the QuickCash Demo app and send money.")

start = time.time()
found, error = x.ai_indicators(TEXT)
print(f"Time: {time.time() - start:.1f} seconds")
if error:
    print("AI NOT WORKING:", error)
else:
    print("AI replied. Items found:", len(found))
    for kind, value in found:
        print(" ", kind, "->", value)
    names = [v for k, v in found if k == "suspect_name"]
    if any("Ravi" in n for n in names) and not any("Meena" in n for n in names):
        print("GOOD: correct suspect")
    else:
        print("CHECK: suspect name is missing or wrong")