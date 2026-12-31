# badv6boot

`badv6boot.py` demonstrates command execution in U-Boot's DHCPv6 client through a forged ADVERTISE. U-Boot builds with `CONFIG_IPV6` and `CONFIG_CMD_DHCP6` are affected before commit [`179aed54f469`](https://github.com/u-boot/u-boot/commit/179aed54f469f4e88354e0477bea1ab2808f99cf), which first shipped in v2026.10. The [writeup](https://aniziki.com/blog/u-boot_rce/) explains the vulnerability.

The tool waits for U-Boot's SOLICIT, fills the network driver's receive buffers with copies of 1 frame, answers the next SOLICIT with the forged ADVERTISE, and sends 1 more frame once U-Boot's REQUEST appears. That last frame starts with `echo` and carries the command for U-Boot to run.

## Quick start

Needs `qemu-system-aarch64` and an `aarch64-linux-gnu-` cross toolchain. Build a U-Boot from before the fix.

```sh
git clone https://github.com/u-boot/u-boot.git
cd u-boot
git checkout baa64b2f892890f00a377eac4a3e685472bb56b5
make CROSS_COMPILE=aarch64-linux-gnu- qemu_arm64_defconfig
./scripts/config -e IPV6 -e CMD_DHCP6
make CROSS_COMPILE=aarch64-linux-gnu- olddefconfig
make CROSS_COMPILE=aarch64-linux-gnu- -j"$(nproc)"
cd ..
```

```sh
./badv6boot.py qemu --uboot u-boot/u-boot.bin --from-elf u-boot/u-boot --arm exploit
```

`qemu` starts QEMU's ARM64 `virt` machine with that image, runs `dhcp6` on U-Boot's console, and prints the console as it goes. U-Boot prints `PWNPROOF_a1b2c3` when the command runs, and the last line reads `RESULT arm=exploit ... executed=True`. Root is not needed, since QEMU's network is a local TCP socket.

`--arm` selects what gets sent.

| Arm | What it does |
| --- | --- |
| `probe` | Default. Prints the first 4 frames U-Boot sends and sends nothing back. |
| `exploit` | The full sequence. |
| `offbyn` | The full sequence with the address shifted by `--offby`. The command must not run. |
| `nopointer` | The full sequence with the address left as zeros. The command must not run. |

`--command` adds a U-Boot command to run after the marker.

```sh
./badv6boot.py qemu --uboot u-boot/u-boot.bin --from-elf u-boot/u-boot --arm exploit --command version
```

`--from-elf` reads the addresses the tool needs from the built `u-boot` ELF with `aarch64-linux-gnu-nm`. `relocaddr` is read from `bdinfo` on the console, and `--relocaddr` checks it against a value you expect. `qemu` exits with status 0 when the arm behaved as it should.

## Raspberry Pi 4

`pi4` targets a physical board from a host on the same Ethernet segment. It needs root for its raw socket, the board at its U-Boot prompt, and the board's serial console on a USB adapter. The tool writes to the serial device and reads the console back from `--logfile`, so something else has to copy the serial device into that file while it runs, with the port already set to the console's speed.

```sh
cat /dev/ttyUSB0 > pi-console.log &
sudo ./badv6boot.py pi4 --iface eth0 --serial /dev/ttyUSB0 --logfile pi-console.log --arm exploit
```

`exploit`, `offbyn` and `nopointer` work as they do for `qemu`. The default arm is `validate`, which reads `relocaddr` with `bdinfo` and sends nothing over the network. `--geom-only` prints where each value lands in the receive buffers and exits without touching hardware.

The built-in addresses belong to `rpi_4_defconfig` with `CONFIG_IPV6` and `CONFIG_CMD_DHCP6` at commit `baa64b2f892`. Another build needs its own addresses from `nm`.
