# Changelog

## [0.0.2](https://github.com/yoggys/packetarium/compare/v0.0.1...v0.0.2) (2026-12-04)


### Features

* always-visible scroll bars, Top / Jump to end buttons, and the … ([#28](https://github.com/yoggys/packetarium/issues/28)) ([47d923d](https://github.com/yoggys/packetarium/commit/47d923d58f7fc68da537515f74239247c7374ecf))
* decode brotli bodies, copy requests as curl, explain undecrypte… ([#22](https://github.com/yoggys/packetarium/issues/22)) ([fdc21c5](https://github.com/yoggys/packetarium/commit/fdc21c5db6739f492efc8d6211c9bb538ff40e61))
* decrypt QUIC / HTTP/3 and TLS 1.2 CBC cipher suites ([#24](https://github.com/yoggys/packetarium/issues/24)) ([e7bca13](https://github.com/yoggys/packetarium/commit/e7bca130f5eeee0cb403cb4c9985bfeeb48d0475))
* drop the oldest packets when the computer runs low on memory ([#11](https://github.com/yoggys/packetarium/issues/11)) ([4a9c5c4](https://github.com/yoggys/packetarium/commit/4a9c5c498b3c693e7601c7d51ee87646a3fbd3a4))
* export HTTP as HAR, query JSON messages with jq-style paths, and status icons ([#27](https://github.com/yoggys/packetarium/issues/27)) ([ef6e46b](https://github.com/yoggys/packetarium/commit/ef6e46b4f7ab43a9993a019797e1879f08377cba))
* highlight every Find match and step through matches inside conversations ([#25](https://github.com/yoggys/packetarium/issues/25)) ([58503bf](https://github.com/yoggys/packetarium/commit/58503bfbae4d68f7b384dfab6e8c7e3027717e04))
* Linux AppImage download, with the packet-capture library built in ([#20](https://github.com/yoggys/packetarium/issues/20)) ([2a6bb7e](https://github.com/yoggys/packetarium/commit/2a6bb7ede3b3e56ec4df7b2770c97df9d70c6960))
* offer programs, TCP problems and all protocols in the filter builder ([#4](https://github.com/yoggys/packetarium/issues/4)) ([f283610](https://github.com/yoggys/packetarium/commit/f28361002650f3bbba0b5ccc10bc04a8a6f74080))
* remember column widths, panel sizes and the window between starts ([#17](https://github.com/yoggys/packetarium/issues/17)) ([7adcef5](https://github.com/yoggys/packetarium/commit/7adcef5bb8fb84838e5dd750dca7864b73227029))
* save a crash dump when Windows closes the app ([#16](https://github.com/yoggys/packetarium/issues/16)) ([1d6c907](https://github.com/yoggys/packetarium/commit/1d6c907c5ff385acb3a6fc59f5afa7f67973e7ae))
* show file loading progress and memory use in the status bar ([#18](https://github.com/yoggys/packetarium/issues/18)) ([4a030e3](https://github.com/yoggys/packetarium/commit/4a030e369994f9b14747d36ac78ff93903964d2a))
* write a crash log and tell the user when an error closes the app ([#5](https://github.com/yoggys/packetarium/issues/5)) ([922b5a4](https://github.com/yoggys/packetarium/commit/922b5a4b6322a5704bd128dc215130768b8471be))


### Bug Fixes

* crash on Windows when threads wait on a lock ([#7](https://github.com/yoggys/packetarium/issues/7)) ([f27bda2](https://github.com/yoggys/packetarium/commit/f27bda278d07e8fe08a70cc79aa9d2ef2d0821b0))
* don't crash on certificates with a broken validity date ([#23](https://github.com/yoggys/packetarium/issues/23)) ([f656221](https://github.com/yoggys/packetarium/commit/f6562216f5fb1d3488e737bb38c1eb1a0cdeb8a8))
* follow new packets again after scrolling back to the end ([#8](https://github.com/yoggys/packetarium/issues/8)) ([3b2b9bf](https://github.com/yoggys/packetarium/commit/3b2b9bff2b597cc1c61f06265f44e7c1599bf1f5))
* fuzz the decoders and fix an overflow in NetBIOS name service decoding ([#19](https://github.com/yoggys/packetarium/issues/19)) ([adef1f9](https://github.com/yoggys/packetarium/commit/adef1f924d7279580a0fed0184c266864169332b))
* keep JSON tree expanded while capturing ([#10](https://github.com/yoggys/packetarium/issues/10)) ([c6a1c83](https://github.com/yoggys/packetarium/commit/c6a1c83aa6a8b43648102e594054dd78eb02861f))
* label TCP analysis like standard analyzers (out of order, fast/spurious retransmission, keep-alive) ([#6](https://github.com/yoggys/packetarium/issues/6)) ([54880f2](https://github.com/yoggys/packetarium/commit/54880f29a3c83baa10e7e5db9938c9bb7fe08e58))
* Messages tab layout and search, JSON search highlights, narrow-window layout, and clearing logged keys ([#29](https://github.com/yoggys/packetarium/issues/29)) ([f8be635](https://github.com/yoggys/packetarium/commit/f8be63502e6ab230f50d6af2fe19f7f416d4ce2a))
* run browser key logging setup in the background, undo it on stop and show it as a status badge ([#2](https://github.com/yoggys/packetarium/issues/2)) ([0d4c0e3](https://github.com/yoggys/packetarium/commit/0d4c0e31e4e24a7c3adbc5e3fa774692a76f3ccd))


### Performance Improvements

* decode packet layers only when a packet is opened ([#13](https://github.com/yoggys/packetarium/issues/13)) ([889bd49](https://github.com/yoggys/packetarium/commit/889bd49cd3ac8e89b68ee5b089832d6d31e19199))
* decrypt only new data during capture and draw only the visible conversation lines ([#26](https://github.com/yoggys/packetarium/issues/26)) ([6964c52](https://github.com/yoggys/packetarium/commit/6964c5293cef86245a93f39f02932594302fa935))
* free and save dropped packets in the background ([#12](https://github.com/yoggys/packetarium/issues/12)) ([2b39e3a](https://github.com/yoggys/packetarium/commit/2b39e3a98e6b5ec872a7f15585c7aa4b725bd486))
* keep conversations instead of rebuilding them when old packets are dropped ([#14](https://github.com/yoggys/packetarium/issues/14)) ([61c51ad](https://github.com/yoggys/packetarium/commit/61c51ada1e121ebf4a3eff564b071bc656997f4e))
* store packets in fewer and smaller allocations ([#15](https://github.com/yoggys/packetarium/issues/15)) ([16043d3](https://github.com/yoggys/packetarium/commit/16043d32c3cd803105719a4cb32a491b57cef8fe))
