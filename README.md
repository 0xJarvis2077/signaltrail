# SignalTrail

SignalTrail is an offline event investigation project. Its initial version
provides a command-line entry point and a dependency-free build; event handling
is developed in subsequent increments. Python 3.11 or newer is required.

```sh
python3 -S -m signaltrail --help
python3 -S -m signaltrail --version
python3 -S -m unittest discover -s tests -v
python3 -S tools/build.py
python3 -S dist/signaltrail.pyz --version
```

The build creates `dist/signaltrail.pyz`, a standalone Python zipapp. It contains
the application package and runs without third-party packages or a network.
