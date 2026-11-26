# pth-audit

Lists `.pth` files in your Python site-packages that run code at interpreter start, and flags risky lines.

**Problem (Reddit):** [684 PyPI packages run code at every Python start](https://www.reddit.com/r/Python/comments/1y0riix/684_pypi_packages_run_code_at_every_python_start/). Python runs any `.pth` line starting with `import` on every start, without importing the package. Recent malicious releases used this.

## Use
```
python3 pth_audit.py            # scan this interpreter's site-packages
python3 pth_audit.py DIR ...    # scan given directories
python3 pth_audit.py --json     # machine output
python3 pth_audit.py --all      # also show known-benign lines
```
Exit code is 1 if any line is `SUSPICIOUS`. `REVIEW` means an unknown import line: look at it. Legit tools sometimes trigger a flag (for example coloredlogs uses `exec` and an env check), so read the line before deleting anything.

## Test
`python3 -m unittest -v`
