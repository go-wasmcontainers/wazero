# CoreMark

`testdata` holds [EEMBC CoreMark](https://github.com/eembc/coremark) at commit
`96a71e474305e2ba177bcc5427a46f5429582bc8`: the `core_*.c` files and
`coremark.h` are unmodified, `testdata/port` is ours. See `testdata/LICENSE.md`.
No binary is committed; build them, then run the test:

```sh
cd internal/integration_test/coremark
src="testdata/core_list_join.c testdata/core_main.c testdata/core_matrix.c testdata/core_state.c testdata/core_util.c testdata/port/core_portme.c"
clang --target=wasm32 -O3 -ffreestanding -nostdlib -Itestdata -Itestdata/port \
  -Wl,--no-entry -Wl,--export=main -o /tmp/coremark.wasm $src
cc -O3 -Itestdata -Itestdata/port -o /tmp/coremark $src
go test -v -run TestCoreMark . -coremark.wasm=/tmp/coremark.wasm -coremark.native=/tmp/coremark
```

The harness times CoreMark's own timed region, interleaves the engines and
reports the median and interquartile range over the rounds. It checks that
CoreMark validated its CRCs. These are not reportable CoreMark scores: a run is
shorter than the ten seconds CoreMark's run rules ask for.
