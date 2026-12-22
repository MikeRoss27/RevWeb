# Third-party licences

The embedded wordlist core (`crates/webrev-pipeline/wordlists/`) is a
curated subset of the MIT-licensed sources below, plus hand-curated
entries written for this project. Provenance, pinned commits, blob
hashes and output SHA-256 values are recorded in
`crates/webrev-pipeline/wordlists/manifest.json`; regeneration is
`scripts/build_wordlist_core.py`. Param Miner, Arjun and Kiterunner
material is never embedded (their licences do not allow it here);
operator-supplied local wordlist files remain the operator's
responsibility.

## SecLists — headers, common paths, raft directories

Source: https://github.com/danielmiessler/SecLists
(`Miscellaneous/Web/http-request-headers/http-request-headers-fields-large.txt`,
credited to Ian Gallagher (@craSH) in SecLists `CONTRIBUTORS.md`;
`Discovery/Web-Content/common.txt`;
`Discovery/Web-Content/raft-medium-directories-lowercase.txt`).
The SecLists files derived from Param Miner
(`BurpSuite-ParamMiner/*`, `burp-parameter-names.txt`) are
deliberately excluded.

```
MIT License

Copyright (c) 2018 Daniel Miessler

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```

## SamLists — parameter names

Source: https://github.com/the-xentropy/samlists
(`sam-cc-parameters-lowercase-all.txt`, CommonCrawl frequency order,
data 2020-2021; only the filtered head is embedded).

```
MIT License

Copyright (c) 2021 Sam Anttila ( https://twitter.com/SamuelAnttila )

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
```
