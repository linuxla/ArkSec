# -*- coding: utf-8 -*-
"""Replace plannerDefaultTmpl / workerDefaultTmpl bodies with v1 (131-aligned) text."""
import io, sys

BASE = r"C:\Users\ADMINI~1\AppData\Local\Temp\migrate"

def replace_tmpl(path, const_name, new_text_path):
    src = io.open(path, encoding="utf-8").read()
    new_body = io.open(new_text_path, encoding="utf-8-sig").read().rstrip("\r\n")
    start_marker = "const %s = `" % const_name
    i = src.index(start_marker) + len(start_marker)
    # closing backtick: first backtick that starts a line (possibly followed by nothing)
    j = src.find("\n`", i)
    if j < 0:
        # maybe the closing is "`)`" or backtick followed by newline char variants
        k = src.find("`", i)
        print("%s: first backtick after start at %d, context: %r" % (const_name, k, src[k-40:k+40]))
        sys.exit(1)
    old_len = j - i
    src = src[:i] + "\n" + new_body + src[j:]
    io.open(path, "w", encoding="utf-8", newline="\n").write(src)
    print("%s: old body %d -> new body %d bytes" % (const_name, old_len, len(new_body.encode("utf-8"))))

replace_tmpl("agent/planner.go", "plannerDefaultTmpl", BASE + r"\planner_v1.txt")
replace_tmpl("agent/worker.go", "workerDefaultTmpl", BASE + r"\worker_v1.txt")
print("OK")
