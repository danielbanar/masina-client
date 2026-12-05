# masina-client

Drone-side programs for an OpenIPC camera (SSC338Q, waybeam encoder) flying over LTE.

| Program | Init script | What it does |
|---|---|---|
| `masinaclient` | `S90masinaclient` | RC link: serial (CRSF) <-> UDP to the ground station (`GROUND_IP:2223`) |
| `masinatelemetry` | `S91masinatelemetry` | telemetry to the ground station (`GROUND_IP:2224`) |
| `modem_link` | `S92modemlink` | LTE link monitor over the modem's DIAG port; one stats line per interval (0.25 s) |
| `modem_alink` | `S93modemalink` | Adaptive link: sets the encoder bitrate, frame rate and noise filtering from the modem stats; thermal throttling |

All of them read `/etc/masina.conf`; `enabled=true` there starts them at boot. `update_masina` (run by
`S90masinaclient`) points waybeam's `outgoing.server` at `udp://GROUND_IP:2222` on every start.

### masinaclient: INAV's altitude above sea level

INAV's CRSF telemetry only sends the altitude over its zero point (about where it armed). For the altitude above
sea level, masinaclient asks the FC every `MSP_POLL_MS` (default `1000`, `0` = never) for waypoint #255, its
current position: MSP_WP (118) as an MSPv1 request inside a CRSF frame (type `0x7A`, 10 bytes:
`C8 08 7A C8 EA 30 01 76 FF EA`), written right after an RC frame so the two never interleave. INAV answers on its
CRSF telemetry with a `0x7B` frame (latitude, longitude and the altitude above sea level in cm), which goes to the
ground with everything else the FC sends; moonlight shows it as `⛰️` under `⬆`. INAV only answers while its CRSF
telemetry runs (as it does when the ground station gets its GPS and attitude), each answer takes one telemetry slot,
hence once a second.

---

## modem_alink: how the link behaves

```
modem_link --(stats line every 0.25 s, UDP 127.0.0.1:2225)--> modem_alink --(HTTP API)--> waybeam
                                                                   |
                                                                   +--> ground station (GROUND_IP:2224): every change
                                                                   +<-- control port 2226 (HTTP/UDP)
```

modem_alink judges the link **only from the modem's own statistics**. It never looks at what the camera actually
sends (no output measurement, no overshoot control): the modem's uplink queue says whether the link keeps up.

### What it reads

On every stats line from modem_link (every 0.25 s; if several are waiting, only the newest counts):

| Field | Used as |
|---|---|
| `qdelay_min`, `ul_buf_min` | the **standing queue**: the smallest delay (ms) and queue (KB) of the interval. A queue that never empties within the interval means the link carries less than is sent. A keyframe only makes a short spike that drains within the interval, so it doesn't count. Without `ul_buf_min` (modems that only log `bsr`) the queue is worked out from `qdelay_min` x `ul_rate`. |
| `qdelay`, `ul_buf` / `bsr` | the interval averages, only for an older modem_link without `qdelay_min` |
| `ul_rate` | what the uplink carried (Mbit/s); while a queue is waiting, the modem sends all the link gives it, so this is the link's capacity |
| `trigger`, `trigger_gap` | the network's measurement rule closest to firing and how many dB it has left (handover / band search / release coming) |
| `earfcn`, `pci` | the serving cell (a change = handover; missing = no service) |

### Every line: classify the link

| State | Standing queue (`qdelay_min` / `ul_buf_min`) | Then |
|---|---|---|
| **congested** | delay >= `qmin_high` **and** queue >= `qbytes_min`, **or** queue >= `qbytes_high` | down the ladder |
| **clear** | delay < `qmin_clear` **or** queue < `qbytes_clear` | after `up_after` s clear: up the ladder |
| neither | in between | hold; the clear timer starts again |

(The numbers per preset are in the table below. With an older modem_link the averages are used the same way, with
`qdelay_high` / `qdelay_clear`.)

### The ladder

One level per complete camera setting (bitrate, frame rate, picture): congestion moves it down, a clear link moves it
up. The levels come from the presets file (below); the repo's `alink_presets.conf`, performance-low preset, 60 fps
camera:

| Level | Bitrate (kbit/s) | Frame rate | Picture |
|---|---|---|---|
| +6 | 4000 (the preset's max) | 60 | full |
| +5 | 3400 | 60 | full |
| +4 | 2800 | 60 | full |
| +3 | 2200 | 60 | full |
| +2 | 1600 | 60 | full |
| +1 | 1000 (the floor) | 60 | full |
| 0 | 1000 | 60 | despike 15, sharpness 0 |
| -1 | 1000 | 40 | despike 15, sharpness 0 |
| -2 | 1000 | 40 | + grayscale |
| -3 | 1000 | 30 | grayscale |
| -4 | 1000 | 20 | grayscale |
| -5 | 1000 | 15 | grayscale |

- **Bitrate levels:** in the repo's file five above the floor, spaced evenly from it to the preset's max (balanced:
  2400 3800 5200 6600 8000; quality: 4000 7000 10000 13000 16000; their floor is level 0, without the despike /
  sharpness level at full frame rate the performance presets have). Fine steps near the top, where it runs most of the time;
  big ones near the floor, where it has to get down fast. The lowest level's bitrate is the floor (stock waybeam
  doesn't encode below 1000).
- **Picture levels:** a lower frame rate (at most the camera's own) and / or forced despike, sharpness or grayscale.
  `ALINK_LINK_LADDER=false` (or `link_ladder=0` on the control port) leaves them out: the ladder ends at the last
  level above the first picture level.
- **Thermal cap:** a level that changes nothing on the camera (a frame rate above the cap) is passed in the same step.
- Every report carries `level=`.

### Congested: down

- **Above level 0:** straight down to the highest level the link carries. **Aim** = `ul_share` x `ul_rate` - standing
  queue x 8 / `drain` (kbit/s): a share of what the link carries, minus enough to empty the queue within `drain`
  seconds. At least one level, and not below `cut_floor` of the bitrate in one go (one stalled interval reads as ~0
  uplink). At most one change per 0.2 s (one per stats line). Without `ul_rate`: one level at a time.
- **From level 0 down:** one level per `ladder_gap` s (performance-* 0.5 s, balanced and quality 1.25 s), counted from
  the last change.
- **Hold while draining:** nothing while the standing queue is on course to be empty within 2 s, at the rate it has
  fallen since the last change. So when a level works, it stops there instead of going on down while the queue from
  before drains.
- Nothing within 1 s of a handover (see below).

### Clear: up

- After `up_after` s clear: **one level per `up_gap` s** (performance-* 1.5 s: from -5 to +6 in 16.5 s).
- **Hold below a failed level:** each congestion remembers the level it started at (`hold_level`). The levels from
  there up wait 10 s after its last congested line. Climbing back and congesting again at that level or lower within
  2 min doubles the wait: 20, 40, then 60 s at most (`hold_n`, `hold`). 2 min without congestion is a fresh start. So
  a level the link can't carry is tried less and less often instead of every few seconds, while the levels below it
  keep moving normally.

### The picture levels on the camera

- Frame rate and bitrate are set with `/api/v1/live/set` (not written to flash).
- The ISP values come from the ladder's despike, sharpness and color columns (`nr_despike`, `sharpness`,
  `color_to_gray`); in the repo's file despike 15 and sharpness 0 from level 0 (balanced and quality: -1), grayscale from -2. The camera's own
  values are read when a level first forces them and put back on a level with `-` (a setting the camera had on auto
  comes back as a fixed value until waybeam restarts). While forced, they are checked every 3 s and set again, since
  waybeam loses them on every restart.

**Note:** the picture levels only help where fewer frames or less noise make the camera send less, i.e. when the
scene needs more than the target (dark, noisy, detailed). A camera that already meets its 1000 kbit/s target puts the
same bits into fewer frames, so on a link that can't carry even the floor, the ladder walks to the bottom without the
queue shrinking. With a waybeam that encodes lower, levels with a lower bitrate let the bitrate go down instead.

### The network's own warnings

From modem_link's `trigger` fields and the serving cell; each is reported once when it starts:

| reason | When | Effect |
|---|---|---|
| `edge` | a rule other than A1 within 2 dB of firing (left again at 3 dB): band search, handover or release coming | nothing goes up; levels down still happen: at the cell edge the uplink is short of transmit power |
| `handover` / `service` | the serving cell changed, or came back after a loss | for 1 s nothing goes down or up: the queue the switch built drains on the new cell, usually the better one |
| `no_service` | no serving cell (the queue fields are NA then) | nothing goes up |

### Thermal throttling

Every 5 s the SoC temperature (`/sys/devices/virtual/mstar/msys/TEMP_R`) is looked up in `/etc/temp_profile.conf`;
the first line it falls in caps the frame rate (`thermal`, `therm_fps=` in the status; moonlight shows OVERHEATING
while it is set):

```
# /etc/temp_profile.conf   <min>-<max> <fps|-> <scale of the full rate|-> <check every s>   first match wins
0-70       -     1       5
70-80      -     0.5     5
80-85      15    -       5
85-999     3     -       5
```

(this is also the built-in default if the file is missing: full rate below 70 °C, half from 70, 15 fps from 80, 3 fps
from 85). The repo's `temp_profile.conf` has exactly these lines to start from; edit it and copy it to
`/etc/temp_profile.conf` on the camera (it is read again on every check, so a change applies without a restart). A cooler band only takes over 2 °C below the hotter one (from 80-85 back to 70-80 at 78 °C), so a
temperature on the edge doesn't flap. The cap wins over everything, the ladder too, and it also
works while the adaptive link is disabled. On `enable=0` the frame rate goes back no higher than the cap; on exit it
goes back to full. It replaces the old `thermal-throttle` script, which reads the frame rate from `/etc/majestic.yaml`
and does nothing under waybeam (disable it: `mv /etc/init.d/S96thermal /etc/init.d/off.S96thermal`).

### The presets file

Every value that steers the adaptive link is in `/etc/alink_presets.conf` (`ALINK_PRESETS` for another path); the
repo's `alink_presets.conf` is the one to start from and documents every setting. Nothing is built in.

```
[settings]                          the thresholds and timings, for every preset that doesn't set them itself
qmin_high = 10
...
hold = 10
...

[performance-low]                   a preset: ALINK_PRESET picks one, preset=<name> on the control port switches
# level  bitrate  framerate  despike  sharpness  color
   5     4000     1          -        -          -
   4     3400     1          -        -          -
   ...
   0     1000     1          -        -          -
  -1     1000     40         15       0          -
  -2     1000     40         15       0          0
   ...

[balanced]
qmin_high = 20                      a preset's own settings (the rest from [settings])
...
# level  bitrate  framerate  despike  sharpness  color
   ...
```

| Column | |
|---|---|
| `level` | numbered without gaps; the top is the highest number |
| `bitrate` | kbit/s; never more than the level above (it may stay the same: a picture level) |
| `framerate` | 1 or less: a share of the camera's rate (60 fps camera: 1 = 60, 0.75 = 45, 0.5 = 30); above 1: frames per second (30 = 30), at most the camera's rate |
| `despike` | the camera's `nr_despike` from this level on, `-` = the camera's own |
| `sharpness` | the camera's `sharpness` from this level on, `-` = the camera's own |
| `color` | 1 color, 0 grayscale, `-` = the camera's own |

- **Settings:** `[settings]` holds every threshold and timing (the repo's file documents each one); a preset can set
  any of them itself as `key = value` in its section. In the repo's file the performance presets are just ladders,
  balanced and quality set their own thresholds.
- **Presets:** any can be added (up to 8), each with any ladder (up to 24 levels).
- **Every setting has to be there:** a missing setting, an unknown one, a bad ladder row or a gap in the ladder makes
  the whole file unusable; the line goes to stderr.
- **Changes apply within 3 s**, no restart: the preset in use goes on with the new values (`presets` report). A file
  with an error is not used, the previous values stay (`presets_error`). Without a usable file at start the adaptive
  link leaves the bitrate alone (`no_presets`) and starts as soon as there is one.

The repo's presets:

The three performance presets react the same (fast, low latency first) and differ only in their max bitrate; their
level 0 tries despike / sharpness at the full frame rate before any frames go.

| | performance-low (default) / -mid / -high | balanced | quality |
|---|---|---|---|
| max bitrate | 4000 / 6000 / 8000 kbit/s | 8000 kbit/s | 16000 kbit/s |
| congested: `qmin_high` / `qbytes_min` / `qbytes_high` | 10 ms / 5 KB / 50 KB | 20 ms / 10 KB / 100 KB | 40 ms / 20 KB / off |
| clear: `qmin_clear` / `qbytes_clear` | 3 ms / 5 KB | 5 ms / 5 KB | 10 ms / 10 KB |
| aim: `ul_share` / `drain` | 70 % / 0.5 s | 80 % / 1.0 s | 90 % / 2.0 s |
| bitrate levels above the floor | low 1600 2200 2800 3400 4000<br>mid 2000 3000 4000 5000 6000<br>high 2400 3800 5200 6600 8000 | 2400 3800 5200 6600 8000 | 4000 7000 10000 13000 16000 |
| lowest in one go (`cut_floor`) | 0.25 of the bitrate | 0.50 | 0.50 |
| up after (`up_after`) | 1.5 s clear | 2.0 s clear | 1.0 s clear |
| a level up every (`up_gap`) | 1.5 s | 1.0 s | 0.75 s |
| a level down from 0 every (`ladder_gap`) | 0.5 s | 1.25 s | 1.25 s |
| older modem_link: `qdelay_high` / `qdelay_clear` | 50 / 20 ms | 50 / 25 ms | 100 / 40 ms |

Max to the floor when the link drops hard: one line in performance-low (4000 x 0.25 = 1000), two (0.25 s) in -mid
and -high (6000 -> 2000 -> 1000, 8000 -> 2400 -> 1000), up to 3 lines (0.5 s) in balanced and 4 (0.75 s) in quality;
when it only weakens, it goes to the level of the aim.

### Examples (performance-low, worked through from the rules)

The link drops to 0.6 Mbit/s for 15 s (it can't carry even the floor), normal scene:

```
 0.00  congestion  +6 -> +1   4000 -> 1000 kbit/s (one line: the aim is below every bitrate level)
 0.50  congestion  0          despike/sharpness, still 60 fps
 1.00  congestion  -1         40 fps
 1.50  congestion  -2         grayscale
 2.00  congestion  -3         30 fps
 2.50  congestion  -4         20 fps
 3.00  congestion  -5         15 fps (the bottom)
15.00  the link is back; the queue drains, clear
16.50  recover     -4 ... 0 by 22.50, one level per 1.5 s
24.00  recover     +1 ... +6 by 31.50
```

A dark scene that needs 3 Mbit/s at 60 fps, the link drops to 2 Mbit/s for 15 s:

```
 0.00  congestion  +6 -> +1   4000 -> 1000 (the aim, 70 % of 2000 minus the queue, is below 1600)
 0.50  congestion  0          despike/sharpness at 60 fps: the camera now sends less than the link carries, the
                              queue drains: holds there
 3.00  recover     +1         the full picture: too much again
 3.50  congestion  0          the second time from +1: +1 and up wait 20 s
23.50  recover     +1         (the link has been back since 15 s), then +2 ... +6 by 31.00
```

### The camera

- **Start:** modem_alink reads the camera's bitrate and frame rate (polled until it answers) and goes to the level at
  or below the camera's bitrate (the top if it is above the preset's max; `max`).
- **Owning the bitrate:** the camera is re-read every 3 s. A bitrate more than 2 % off what modem_alink set came from
  someone else (e.g. the ground station's bitrate slider): it carries on from there (`external`, at the level at or
  below it), and that is what it gives back later. A frame rate it lowered that the camera lost (encoder restart) is set again.
- **Giving back:** on `enable=0` or exit (SIGINT/SIGTERM), the bitrate it took over (or the last external one), the
  full frame rate and the camera's ISP values go back.
- **No stats:** 3 s without a stats line -> `no_data`, nothing changes until they come back.
- waybeam API used: `GET /api/v1/get?video0.bitrate`, `?video0.fps`, `GET /api/v1/set?video0.bitrate=<kbit/s>`,
  `GET /api/v1/live/set?video0.fps=<n>` (falls back to `/api/v1/set` on cameras without `live/set`), `GET /api/v1/iq`,
  `GET /api/v1/iq/set?nr_despike=|sharpness=|color_to_gray=`.

### /etc/masina.conf

| Key | Default | |
|---|---|---|
| `ALINK_ENABLED` | `true` | adaptive link on/off |
| `ALINK_PRESET` | `performance-low` | a preset in the presets file (its first if there is none of that name) |
| `ALINK_PRESETS` | `/etc/alink_presets.conf` | the presets file |
| `ALINK_LINK_LADDER` | `true` | the picture levels below 0 (see above) |
| `ALINK_THERMAL` | `true` | thermal throttling |
| `ALINK_TEMP_PROFILE` | `/etc/temp_profile.conf` | thermal profile |
| `ALINK_CAMERA` | `127.0.0.1:80` | waybeam HTTP API |
| `ALINK_CONTROL_PORT` | `2226` | control port (HTTP and UDP) |
| `GROUND_IP` | | every change is reported there on port 2224 |

### Control port (2226, HTTP or UDP)

Changes are not kept: `/etc/masina.conf` sets the values at start. Keys may be prefixed `alink.`; several at once,
separated by `&` or `;`. No query = status only. A bad key or value answers `error=bad_command` (HTTP 400).

| Key | Values |
|---|---|
| `enable` | `0` / `1` |
| `preset` | a preset in the presets file |
| `link_ladder` | `0` / `1` |

```sh
curl 'http://<drone>:2226/'                                    # status
curl 'http://<drone>:2226/?preset=balanced&link_ladder=0'
echo 'preset=quality;enable=1' | nc -u -w1 <drone> 2226
```

### Status and reports

```
ALINK;time=00:51:46;enabled=1;preset=performance-low;bitrate=1000kbps;max=4000kbps;fps=30;fps_cap=30;isp_floor=2;
      link_ladder=1;temp=64C;therm_fps=0;level=-3;manual=3000kbps
```

| Field | |
|---|---|
| `bitrate` | target given to the encoder (waybeam counts in units of 1024 bit/s) |
| `max` | the preset's max |
| `fps` | frame rate the camera runs |
| `fps_cap` | frame rate the level allows |
| `isp_floor` | the level's forced camera values: 0 none, 1 despike / sharpness, 2 grayscale |
| `link_ladder` | 1 = the picture levels below 0 are on |
| `temp`, `therm_fps` | SoC temperature and the thermal frame-rate cap (0 = none); missing until the temperature was read |
| `level` | the ladder level: the highest is the preset's max; in the repo's file the floor with the full picture is +1 in the performance presets, 0 in the others |
| `manual` | bitrate given back on disable/exit (status reply only) |

Every change is printed and sent to `GROUND_IP:2224` with `prev=` and `reason=`, plus the link fields (`qdelay`,
`queue`, `ul_rate`, `qdelay_min`, `queue_min`, `trigger`, `trigger_gap`) when it came from a stats line:

| reason | |
|---|---|
| `start`, `enable`, `disable`, `exit` | modem_alink took over / gave the camera back |
| `max` | bitrate clamped to the preset's max |
| `congestion`, `recover` | a level down / up (these also carry `hold_level`, `hold_n`, `hold` once a congestion was remembered) |
| `external` | someone else changed the bitrate; carried on from there |
| `fps` | frame rate set again (e.g. after the camera lost it) |
| `thermal` | the thermal frame-rate cap changed |
| `preset`, `link_ladder_on`, `link_ladder_off` | changed on the control port |
| `edge`, `handover`, `service`, `no_service` | network events from modem_link |
| `presets`, `presets_error`, `no_presets` | the presets file changed and is used / has an error (the old values stay) / is missing or unusable at start (the bitrate is left alone) |
| `no_data` | no stats for 3 s, everything held |

### Building

The camera is armv7 hard-float. The binary is linked statically so it does not depend on the camera's glibc version
(e.g. with the Bootlin `armv7-eabihf--glibc--stable` toolchain):

```sh
TC=/path/to/armv7-eabihf--glibc--stable-2026.08-1/bin
$TC/arm-buildroot-linux-gnueabihf-gcc -march=armv7-a -mfpu=neon -mfloat-abi=hard -mtune=cortex-a7 -O2 \
    -fdata-sections -ffunction-sections -Wall -static modem_alink.c -o modem_alink -Wl,--gc-sections
$TC/arm-buildroot-linux-gnueabihf-strip modem_alink
```

(`make modem_alink` with `arm-linux-gnueabihf-gcc` works too, dynamically linked.) The `getaddrinfo` warning of a
static glibc link is harmless: only numeric addresses are resolved.

### Installing

```sh
# on the camera
/etc/init.d/S93modemalink stop
cp /usr/bin/modem_alink /usr/bin/modem_alink.orig     # once
wget -O /usr/bin/modem_alink http://<pc>:8000/modem_alink && chmod +x /usr/bin/modem_alink
wget -O /etc/alink_presets.conf http://<pc>:8000/alink_presets.conf    # the presets (needed)
wget -O /etc/temp_profile.conf http://<pc>:8000/temp_profile.conf      # optional: the thermal profile
/etc/init.d/S93modemalink start
```

To see its output, run it by hand instead of through the init script: `modem_alink > /tmp/alink.log 2>&1 &`
(stop it with `killall modem_alink`; the init script only stops the copy it started).

### Testing without a modem

modem_alink reads modem_link's lines from `127.0.0.1:2225`; fake ones can be sent from the camera itself
(`socat` is on the image):

```sh
# congested: big standing queue, 0.5 Mbit/s uplink
echo "SIM;qdelay=300;ul_buf=60;ul_rate=0.50;qdelay_min=250;ul_buf_min=50" | socat - UDP-SENDTO:127.0.0.1:2225
# clear
echo "SIM;qdelay=2;ul_buf=0.5;ul_rate=8.00;qdelay_min=1;ul_buf_min=0.2" | socat - UDP-SENDTO:127.0.0.1:2225
```

Send them 4x per second (`while :; do echo ... | socat ...; sleep 0.25; done`). Expected with performance-low from a
3000 kbit/s bitrate (it starts at +4, 2800), 10 s congested then clear (worked through from the rules):

```
 0.00  congestion  +4 -> +1   2800 -> 1000
 0.50  0 (despike/sharpness)   1.00  -1 (40 fps)   1.50  -2 (grayscale)   2.00  -3 (30 fps)   2.50  -4 (20 fps)
 3.00  -5 (15 fps)
10.00  clear lines start
11.50  recover     -4, then one level per 1.5 s: 0 at 17.50, +1 at 19.00, +4 at 23.50, +6 at 26.50
```

The fake queue never shrinks, so the ladder runs all the way down; a real link that recovers stops it earlier.
