<!-- banner:start -->
<p align="center"><img src="docs/images/banner.png" alt="bit-manifest" width="100%"></p>
<!-- banner:end -->

# bit-manifest

`bit-manifest` is a zero-dependency Python CLI that binds FPGA deployment artifacts (`.bit`, `.hwh`/`.xsa`, CSR JSON, XDC, driver files, target part, clocks, and git commit) into a verifiable SHA-256 manifest so your board overlay and host driver never drift out of sync.

### Quick start

```sh
git clone https://github.com/Ian684/bit-manifest.git
cd bit-manifest

python -m bit_manifest pack examples/pack_config.json --out build/manifest.json --target pynq-z2
python -m bit_manifest verify build/manifest.json --root examples --check-compatibility --strict
python -m bit_manifest diff old_manifest.json new_manifest.json --strict
```

## Development

Requires Python 3.10+; zero external dependencies.

```sh
python -m unittest discover -s tests -v
python -m compileall -q bit_manifest tests
```

## License

Copyright © 2026 Ian684. Licensed under the MIT License; see [LICENSE](LICENSE).
