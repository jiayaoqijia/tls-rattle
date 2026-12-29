#!/usr/bin/env python3
"""Breaks the new crates one way at a time, and shows that the proofs refuse each fault.

    tools/break_proofs.py FOLDER [PACKAGE...]

copies the repository to FOLDER, which has to be beside this one, where the copy finds
Rattle. There it makes each change below, asks Rattle for the goals that are left open, and
takes the change back. Each fault could make the code panic or run forever, so each has to
leave a goal open: that the build just fails isn't enough. The harmless changes at the end
look alike, but something else makes up for them, so they have to be accepted.

PACKAGE is one of `tls`, `tls_crypto`, `tls_signatures` and `tls_x509`. Without any, all
are tried. `BAZEL` can name another program than `bazel`.
"""

import os
import re
import shutil
import subprocess
import sys

# The package, the file, what goes wrong, and what is replaced by what.
FAULTS = [
    ("tls_x509", "der.rs", "a removed length check in the DER parser: a slice past the end", [
        ("        let value = match rest.get(header..end) {\n            Some(value) => value,\n"
         "            None => return Err(Error::Malformed),\n        };",
         "        let value = &rest[header..end];")]),
    ("tls_x509", "der.rs", "an unchecked add", [
        ("self.at = self.at.saturating_add(end);", "self.at += end;")]),
    ("tls_x509", "der.rs", "a loop without an end", [
        ("            match number.get(start) {\n                Some(0) => start += 1,",
         "            match number.get(start) {\n                Some(0) => {}")]),
    ("tls_x509", "name.rs", "an index past the end", [
        ("                    if tails >= 8 {\n                        return None;\n                    }\n", "")]),
    ("tls_x509", "time.rs", "an underflow", [
        ("        if days >= length {\n            days -= length;",
         "        if days + 1 >= length {\n            days -= length;")]),
    ("tls_signatures", "rsa.rs", "an underflow", [
        ("    while i < n {\n        let byte = match bytes.get(n - 1 - i) {",
         "    while i <= n {\n        let byte = match bytes.get(n - 1 - i) {")]),
    ("tls_signatures", "rsa.rs", "a loop without an end", [("        skip += 1;", "        skip += 0;")]),
    ("tls_signatures", "rsa.rs", "a division by zero", [
        ("    if size == 0 {\n        // Never: each hash here has 32 bytes or more.\n        return out;\n    }\n", "")]),
    ("tls_signatures", "field.rs", "a loop without an end", [
        ("            i -= 1;\n            let bit", "            let bit")]),
    ("tls_signatures", "hash.rs", "an index past the end", [("while i < size && i < 64 {", "while i < size {")]),
    ("tls_crypto", "aead.rs", "an underflow", [
        ("        if text.len() < TAG {\n            return false;\n        }\n", "")]),
    ("tls_crypto", "aead.rs", "an index past the end", [
        ("                for i in 0..12 {\n                    nonce[i] = sample[i + 4];",
         "                for i in 0..13 {\n                    nonce[i] = sample[i + 4];")]),
    ("tls_crypto", "hash.rs", "an index past the end", [("    for i in 0..48 {", "    for i in 0..65 {")]),
    ("tls", "record.rs", "a removed length check in the record parser", [
        ("            let record = match rest.get(..length + 5) {\n                Some(record) => record,\n"
         "                None => break,\n            };\n",
         "            let record = &rest[..length + 5];\n")]),
    ("tls", "record.rs", "a counter of records that overflows", [
        ("match self.count.checked_add(1) {", "match Some(self.count + 1) {")]),
    ("tls", "record.rs", "an underflow", [("        if end == 0 {\n", "        if end == usize::MAX {\n")]),
    ("tls", "handshake.rs", "a removed length check in the message parser", [
        ("        match buffer.get(..length + 4) {\n            Some(message) => Ok(Some(message.to_vec())),\n"
         "            None => Ok(None),\n        }\n",
         "        Ok(Some(buffer[..length + 4].to_vec()))\n")]),
    ("tls", "handshake.rs", "a loop without an end", [("        for _ in 0..most {", "        loop {")]),
    ("tls", "wire.rs", "a slice past the end", [
        ("let found = self.bytes.get(self.at..end)?;", "let found = &self.bytes[self.at..end];")]),
    ("tls", "quic.rs", "an index past the end", [("        while i < 8 {", "        while i < 9 {")]),
]

HARMLESS = [
    ("tls_crypto", "hash.rs", "a label's length is far below 2^64", [
        ("PREFIX.len().wrapping_add(label.len())", "(PREFIX.len() + label.len())")]),
    ("tls_signatures", "field.rs", "no limb past the sixth, as there are 48 bytes at most", [
        ("        if limb < 6 {\n            out[limb] |= (byte as u64) << (8 * (i % 8));\n        }",
         "        out[limb] |= (byte as u64) << (8 * (i % 8));")]),
]


def open_goals(folder, package):
    """Whether Rattle refuses the package, and the goals that it leaves open."""
    target = "//crates/%s:%s.dev" % (package, package)
    command = [os.environ.get("BAZEL", "bazel"), "run", "--color=no", "--curses=no"]
    result = subprocess.run(
        command + [target], cwd=folder, capture_output=True, text=True, check=False
    )
    text = result.stdout + result.stderr
    return result.returncode != 0, re.findall(r"^    goal (\S+?)(?:, line \d+)? :", text, re.M)


def main():
    if len(sys.argv) < 2:
        sys.exit(__doc__)
    here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    folder = os.path.abspath(sys.argv[1])
    if os.path.dirname(folder) != os.path.dirname(here) or folder == here:
        sys.exit("FOLDER has to be beside " + here)
    if os.path.exists(folder):
        sys.exit(folder + " exists already")
    chosen = sys.argv[2:]
    skipped = shutil.ignore_patterns("target", ".git", "bazel-*", ".claude", "MODULE.bazel.lock")
    shutil.copytree(here, folder, ignore=skipped)
    wrong = tried = 0
    for changes, is_harmless in ((FAULTS, False), (HARMLESS, True)):
        for package, file, what, replacements in changes:
            if chosen and package not in chosen:
                continue
            path = os.path.join(folder, "crates", package, "src", file)
            with open(path, encoding="utf-8") as source:
                original = source.read()
            text = original
            for old, new in replacements:
                if text.count(old) == 0:
                    sys.exit("%s/%s has no longer: %s" % (package, file, old))
                text = text.replace(old, new)
            with open(path, "w", encoding="utf-8") as out:
                out.write(text)
            refused, goals = open_goals(folder, package)
            with open(path, "w", encoding="utf-8") as out:
                out.write(original)
            is_right = not refused if is_harmless else refused and bool(goals)
            tried += 1
            wrong += not is_right
            found = ", ".join(goals[:3]) or ("refused without a goal" if refused else "accepted")
            print("%s %s/%s: %s (%s)" % ("ok   " if is_right else "WRONG", package, file, what, found), flush=True)
    print("%d changes, %d not as expected" % (tried, wrong))
    sys.exit(wrong > 0)


if __name__ == "__main__":
    main()
