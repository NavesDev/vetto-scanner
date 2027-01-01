# Changelog

## 0.1.0 (2027-01-01)


### Features

* add the desktop app with the frosted-glass interface ([ba84f19](https://github.com/NavesDev/vetto-scanner/commit/ba84f19dc3ffcab8bab133e6094d71dc15fbb8fa))
* check digital signatures and detect protected code ([50d4e79](https://github.com/NavesDev/vetto-scanner/commit/50d4e79b32bedf11871396fe39a24cd97691b803))
* check for and install updates from Settings or `vetto update` ([4bc20cc](https://github.com/NavesDev/vetto-scanner/commit/4bc20cc2b84008ca94b3ad5ed4ebdf44ee6b0281))
* choose which files ClamAV checks, or turn it off ([4eeb83b](https://github.com/NavesDev/vetto-scanner/commit/4eeb83bcfdcbf85a305f4142f399340833d68886))
* decide each file's verdict from engine and static signals ([8d813b9](https://github.com/NavesDev/vetto-scanner/commit/8d813b94b96b274f9c4e2afaaa673814286144d1))
* give the installer its own icon ([25fde2c](https://github.com/NavesDev/vetto-scanner/commit/25fde2ccbd477cdb4df6eb673937dc98368e992c))
* give the window its own frosted title bar and fix the app icon ([74e3c22](https://github.com/NavesDev/vetto-scanner/commit/74e3c22d5394d3e3dfd7afd794a5fe10529282f9))
* install Vetto per user with ClamAV and the command line included ([d2eec75](https://github.com/NavesDev/vetto-scanner/commit/d2eec75a26f819b22667677a06cea3edea3e4001))
* inventory files by real type, hash and priority ([8941c73](https://github.com/NavesDev/vetto-scanner/commit/8941c738994abf8548b2dd4b682a92508f367256))
* list and reopen saved scan reports ([724bade](https://github.com/NavesDev/vetto-scanner/commit/724bade3f604caf255d992127538674fb47feee2))
* list every file with each engine's answer, and open report files ([eb12acc](https://github.com/NavesDev/vetto-scanner/commit/eb12acc64196e391673b7f170dfa5e407984923e))
* look up file hashes on VirusTotal ([5cec552](https://github.com/NavesDev/vetto-scanner/commit/5cec552960c301621e440d6f7b8c29fa02acc56e))
* publish Vetto Dev builds side by side with Vetto ([9bd7cdf](https://github.com/NavesDev/vetto-scanner/commit/9bd7cdfb272835a631404dcc26dc556136cdd285))
* resume a scan that stopped before the end ([16dcd97](https://github.com/NavesDev/vetto-scanner/commit/16dcd97e664555404aa32a465ca9ba3be888bba5))
* reuse VirusTotal answers for 24 hours ([e35854e](https://github.com/NavesDev/vetto-scanner/commit/e35854ed9d8be9e6a66fc090d3e909f3eca4e7e4))
* scan big folders faster with performance presets and a scan log ([08a8d2d](https://github.com/NavesDev/vetto-scanner/commit/08a8d2d71653154369e94e80a18f7668d4df8343))
* scan files from the command line ([fd4f471](https://github.com/NavesDev/vetto-scanner/commit/fd4f471aad1d5056c559a243068c707eccae6786))
* scan files with bundled ClamAV ([5ec6701](https://github.com/NavesDev/vetto-scanner/commit/5ec6701fc3b926cb3aaa5621fae00762e2441559))
* scan files with Microsoft Defender ([9eee292](https://github.com/NavesDev/vetto-scanner/commit/9eee292c051bbf9857b91568a7ab2671c2012fd9))
* show engine status and update the ClamAV database ([cdb5c57](https://github.com/NavesDev/vetto-scanner/commit/cdb5c579d90777c78c27e79a4361e41b060e3a27))
* show what is new in an update before you install it ([88df70f](https://github.com/NavesDev/vetto-scanner/commit/88df70f8381580c7e80cc06452a68b76b8512e7e))
* store the VirusTotal key in Windows Credential Manager ([b3e7007](https://github.com/NavesDev/vetto-scanner/commit/b3e7007d114fcaec1e1bfd2a0e498c49051c2f9c))


### Bug Fixes

* Defender no longer stops a scan when MpCmdRun is interrupted from ([eb12acc](https://github.com/NavesDev/vetto-scanner/commit/eb12acc64196e391673b7f170dfa5e407984923e))
* keep scanning folders with files over 2 GB ([ab3f42a](https://github.com/NavesDev/vetto-scanner/commit/ab3f42aa9ae631a38e4f7d3e3f94c41bcee8e7f6))
* stop calling files inconclusive when a few VirusTotal engines skip them ([913c497](https://github.com/NavesDev/vetto-scanner/commit/913c497d1f975d04fb4874aaeb0bc91ac365ac55))


### Documentation

* add navigable UI mockup with three variations ([5302ad9](https://github.com/NavesDev/vetto-scanner/commit/5302ad95bac54cd495289e0b710c469683aaabbd))
* add specification, architecture, verdict rules and error policy ([a037c7a](https://github.com/NavesDev/vetto-scanner/commit/a037c7a5cf6a3f1f46022562f4354e265c5c9c69))
* drop Job Objects from the platform layer list ([754e3ca](https://github.com/NavesDev/vetto-scanner/commit/754e3caf57a1c51a8f9aa463b51477e370248508))
* record approved frosted glass look (A3) ([9de3769](https://github.com/NavesDev/vetto-scanner/commit/9de376971cf442fdda1244085a5ace21900a4374))
* replace mockup variations with four glass styles ([057440a](https://github.com/NavesDev/vetto-scanner/commit/057440ae19c8a811ab1b2dd1497574c4fab6a6cc))
* rewrite the README with screenshots and install steps ([a82a3a1](https://github.com/NavesDev/vetto-scanner/commit/a82a3a1f8bf05117cf5140d87ddf3f4c3be0a954))
* rewrite the README with screenshots and install steps ([c130392](https://github.com/NavesDev/vetto-scanner/commit/c130392a8d2e047af6747ff26b3876a156d1936e))
