# Contributing to WarpLane

Contributions, bug reports, and feature ideas are welcome!

## Principles
- **Zero runtime dependencies**: Both `src/warplane/server.py` and `src/warplane/send.py` use only the Python 3 standard library. `src/warplane/WarpLaneSender.cs` and `src/warplane/send.ps1` target C# 5.0 / .NET Framework 4.x so they compile and run natively on any Windows 10/11 PC.
- **Data safety first**: Never write partial unverified data directly over destination files. All writes must pass SHA-256 validation before atomic promotion.
- **No personal or environment-specific data**: Never commit tokens, private IPs, or local machine paths.

## Running Tests Locally

```bash
python -m unittest discover -s tests -v
```

On Windows, you can also build and test the standalone executables:

```powershell
powershell -ExecutionPolicy Bypass -File scripts\build_windows.ps1
python -m unittest discover -s tests -v
```

## Pull Request Checklist
1. Ensure all tests in `tests/test_warplane.py` pass on Python 3.10+.
2. Keep `src/warplane/send.ps1` and `src/warplane/WarpLaneSender.cs` protocol-compatible (`WPL1` + chunk headers).
3. Update `README.md` if adding or modifying CLI flags or endpoints.
