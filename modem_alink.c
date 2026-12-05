/* Adaptive video bitrate over LTE, driven by the uplink queue that modem_link measures on the modem.
 *
 * modem_link sends each of its key=value lines to 127.0.0.1:2225 as well (the DIAG port can only have one reader).
 * modem_alink takes the uplink queue (ul_buf: exact bytes waiting in the modem, or bsr where the modem does not log
 * it), qdelay (queue / uplink rate) and ul_rate from them and sets the encoder bitrate over the camera's HTTP API
 * (/api/v1/set?video0.bitrate=<kbit/s>). It decides on every stats line, so it reacts as fast as modem_link's interval
 * (0.25 s in S92modemlink).
 *
 * Congestion is a standing queue: qdelay_min / ul_buf_min, the smallest queue of the interval. A queue that never
 * empties means the link carries less than is sent. Video keyframes only make short spikes that drain within the
 * interval, so they leave it near 0 (with the interval average they read as congestion and cut the bitrate for
 * nothing: 16 % of the 0.25 s lines at 7 Mbit/s with 12x keyframes, against 0 for the standing queue). Lines without
 * qdelay_min (older modem_link) use the interval average as before.
 *
 * The ladder: one level per camera setting, from the cheapest picture at the bottom to the preset's max at the top
 * (performance preset, 60 fps camera, defaults):
 *   +5  4000 kbit/s (the preset's max)  60 fps
 *   +4  3400                            |
 *   +3  2800                            | LV_UP levels, evenly from ALINK_MIN_BITRATE to the max: fine steps near the
 *   +2  2200                            | top, where it runs most of the time
 *   +1  1600                            |
 *    0  1000 (ALINK_MIN_BITRATE)        60 fps, the full picture
 *   -1  1000                            40 fps (2/3) + despike 15, sharpness 0
 *   -2  1000                            40 fps, grayscale
 *   -3  1000                            30 fps (1/2), grayscale
 *   -4  1000                            20 fps, grayscale
 *   -5  1000                            15 fps, grayscale (then 12 10, not below ALINK_MIN_FPS)
 * Without ALINK_LINK_LADDER the bottom is 0. A level that would change nothing on the camera (a frame rate above the
 * thermal cap) is passed in the same step. How hard it reacts comes from a preset (table below):
 *   congested -> down. Above 0: straight to the highest level the link carries (ul_share of the uplink rate, minus
 *                enough to empty the queue within `drain` s), at least one level and at most to cut_floor of the
 *                bitrate in one go, one change per MIN_GAP. From 0 down: one level per ladder_gap (performance 0.5 s,
 *                the others 1.25 s). Nothing while the standing queue is on course to be gone within LADDER_DRAIN s
 *                since the last change (the last change is doing it): the queue decides, not the uplink rate. Going by
 *                the rate rather than by whether the queue shrinks also works when only bsr is there (tops out at
 *                150 KB).
 *   clear     -> up one level per up_gap s once clear for up_after s. Nothing queued counts as clear.
 *   otherwise -> hold.
 * Each congestion remembers the level it started at; from there up the levels wait CEIL_HOLD s after its last
 * congested line. Climbing back and congesting again at that level or lower within CEIL_MEMORY s doubles the wait
 * (10 20 40 60 s); CEIL_MEMORY s without congestion is a fresh start. So a level the link cannot carry is tried less
 * and less often instead of every few seconds.
 * The network's own rules (modem_link's trigger fields: the measurement rule closest to firing) say when the link is
 * about to change:
 *   edge      -> a rule within 2 dB of firing (A2 band search, A3/A5 handover, the last-resort A2 before a release;
 *                not A1, the signal getting better): no raising, the link it would probe is about to go. Cuts still
 *                happen, at the cell edge the uplink is short of transmit power.
 *   handover  -> for 1 s after the serving cell changes (a handover, or service back after a release) no cut: the
 *                queue the switch built drains on the new cell, which is usually the better one.
 *   no service-> no serving cell (radio link lost, released): no raising. The queue fields are NA then, which the
 *                interval-average fallback would read as clear.
 * Each is reported once when it starts (reason=edge / handover / no_service / service).
 *
 * The bitrate goes no lower than ALINK_MIN_BITRATE (default 1000 kbit/s: waybeam does not encode below that). Only the
 * link decides (the standing queue); what the camera actually sends is not looked at. The camera's own ISP values are
 * kept and put back; while forced they are set again every ISP_EVERY s (waybeam loses them on every restart). Bitrate
 * and frame rate go through /api/v1/live/set (not written to flash) where the camera has it. Every report carries
 * level=; congestion and recover lines also the remembered level (hold_level=, hold_n=, hold= s).
 *
 * Thermal: the SoC temperature (/sys/devices/virtual/mstar/msys/TEMP_R) caps the frame rate by /etc/temp_profile.conf
 * ("<min>-<max> <fps|-> <scale of the full rate|-> <update s>", first matching line; the camera's own profile if
 * missing), back up THERM_HYST degrees below the hotter band. This wins over everything (the ladder, ALINK_MIN_FPS) and
 * also works while disabled (replaces the thermal-throttle script).
 *
 * While enabled it owns the bitrate: a change from someone else (e.g. the ground station's bitrate slider) is where it
 * carries on from. The bitrate and frame rate the camera had when modem_alink took over, or the last change from
 * someone else, are restored when it is disabled or stops. No stats for 3 s: the bitrate is held.
 *
 * Control on port 2226 (all interfaces), HTTP or UDP: enable=0|1, preset=performance|balanced|quality and
 * link_ladder=0|1, keys optionally prefixed "alink.". Both answer with a status line (ALINK;...;enabled=1;preset=...;bitrate=...).
 *   curl 'http://<drone>:2226/?preset=performance&enable=1'       any path; no query = status only
 *   echo 'preset=quality;enable=1' | nc -u -w1 <drone> 2226
 *
 * /etc/masina.conf: ALINK_ENABLED=true|false (default true), ALINK_PRESET (default performance), ALINK_CAMERA=host[:port]
 * (default 127.0.0.1:80), ALINK_MIN_BITRATE=<kbit/s> (default 1000), ALINK_MIN_FPS (default 15),
 * ALINK_LINK_LADDER=true|false (default true), ALINK_BUF_CLEAR=<KB> (default 100, 0 = off: no going back up until no
 * stats line's buffer (ul_buf_max) has peaked at this or more for BUF_QUIET s), ALINK_THERMAL=true|false (default true), ALINK_TEMP_PROFILE=<path>
 * (default /etc/temp_profile.conf), ALINK_CONTROL_PORT (default 2226), GROUND_IP: every
 * change is sent there on port 2224 as "ALINK;time=...;enabled=...;preset=...;bitrate=...;...;reason=...".
 *
 * usage: modem_alink [performance|balanced|quality]      SIGINT/SIGTERM gives the camera back and exits
 */
#define _GNU_SOURCE
#include <netdb.h>
#include <netinet/in.h>
#include <signal.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define MASINA_CONF "/etc/masina.conf"
#define GROUND_PORT "2224"
#define ALINK_PORT 2225 /* modem_link's lines arrive here on 127.0.0.1 */

#define MIN_GAP 0.2       /* s between changes: one per modem_link line at its 0.25 s interval, with some jitter */
#define LV_UP 5           /* bitrate levels above 0 (the floor), evenly up to the preset's max */
#define LV_MAX 16         /* levels in all */
#define CEIL_HOLD 10.0    /* s the levels from where a congestion started wait after its last congested line ... */
#define CEIL_HOLD_MAX 60.0 /* ... doubled each time it is the same again, up to this */
#define CEIL_MEMORY 120.0 /* s without congestion: the next one is a fresh start */
#define FPS_DEFAULT 60    /* if the camera does not say */
#define FPS_RETRY 10.0    /* s before trying again after the camera refused a frame rate */
#define GET_EVERY 3.0     /* s between camera polls */
#define STATS_TIMEOUT 3.0 /* s without stats before reporting no_data */
#define HTTP_TIMEOUT 1    /* s */
#define EDGE_GAP 2.0      /* dB: a network rule this close to firing (search, handover, release): no raising */
#define HO_GRACE 1.0      /* s after a cell change without cuts: the queue the switch built drains on the new cell */
#define LADDER_DRAIN 2.0  /* s: no stage down while the standing queue is on course to be gone within this */
#define BUF_QUIET 3.0     /* s without a line peaking at ALINK_BUF_CLEAR before anything goes back up */
#define ISP_EVERY 3.0     /* s between checks that the camera still has the forced ISP values */
#define ISP_N 3
#define THERM_TEMP "/sys/devices/virtual/mstar/msys/TEMP_R"
#define THERM_HYST 2      /* degrees below a band before going back up from it */
#define THERM_MAX 16      /* profile lines */

/* the ladder's ISP values (/api/v1/iq): despike 15 and sharpness 0 (ISP_SOFT), grayscale too (ISP_FULL) */
static const struct { const char *iq; int floor; } ISP_KEYS[ISP_N] = {
    { "nr_despike", 15 }, { "sharpness", 0 }, { "color_to_gray", 1 },
};
enum { ISP_OFF, ISP_SOFT, ISP_FULL };
static int isp_forced(int level, int i) { return level >= ISP_FULL || (level == ISP_SOFT && i < 2); }

/* ---- presets */
typedef struct {
    const char *name;
    long max_bitrate;                  /* kbit/s */
    double qdelay_high, qbytes_min;    /* congested: qdelay >= qdelay_high ms with >= qbytes_min KB queued ... */
    double qbytes_high;                /* ... or >= qbytes_high KB queued whatever the delay (0 = off) */
    double ul_share, drain;            /* down to the level the link carries: ul_share of the uplink rate, minus the
                                        * queue over drain s ... */
    double cut_floor;                  /* ... but not below cut_floor of the bitrate in one go (one stalled interval
                                        * reads as ~0 uplink) */
    double qdelay_clear, qbytes_clear; /* clear: qdelay < qdelay_clear ms, or < qbytes_clear KB queued */
    double up_after, up_gap;           /* up one level per up_gap s once clear for up_after s */
    double qmin_high, qmin_clear;      /* standing queue (qdelay_min, ms): congested at >= qmin_high with
                                        * >= qbytes_min KB still queued (or >= qbytes_high KB), clear below qmin_clear */
    double ladder_gap;                 /* s between levels down from 0 (and after the last change before that) */
} preset_t;

/* the small qbytes_min keeps a near-idle link from looking congested: modem_link floors the rate at 0.5 Mbit/s,
 * so a 3 KB burst alone already reads as 50 ms */
static const preset_t PRESETS[] = {
    /*               max     congested       aim          cut     clear     up          standing  ladder */
    { "performance", 4000,   50, 5, 50,      0.70, 0.5,   0.25,   20, 5,    1.5, 1.5,   10, 3,    0.5 },
    { "balanced",    8000,   50, 10, 100,    0.80, 1.0,   0.50,   25, 5,    2.0, 1.0,   20, 5,    1.25 },
    { "quality",     16000,  100, 20, 0,     0.90, 2.0,   0.50,   40, 10,   1.0, 0.75,  40, 10,   1.25 },
};

/* frame-rate steps, highest first: even decimations of the full rate (60: 60 40 30 20 15 12 10) */
#define FPS_NSTEPS 7
static int fps_step(int full, int i)
{
    static const int num[FPS_NSTEPS] = { 1, 2, 1, 1, 1, 1, 1 }, den[FPS_NSTEPS] = { 1, 3, 2, 3, 4, 5, 6 };
    return full * num[i] / den[i];
}

static volatile sig_atomic_t stop;
static void on_sig(int s) { (void)s; stop = 1; }

static double now(void)
{
    struct timespec ts;
    clock_gettime(CLOCK_MONOTONIC, &ts);
    return ts.tv_sec + ts.tv_nsec / 1e9;
}

/* 1/on/true/yes, 0/off/false/no, else -1 */
static int truthy(const char *v)
{
    if (!strcmp(v, "1") || !strcasecmp(v, "on") || !strcasecmp(v, "true") || !strcasecmp(v, "yes"))
        return 1;
    if (!strcmp(v, "0") || !strcasecmp(v, "off") || !strcasecmp(v, "false") || !strcasecmp(v, "no"))
        return 0;
    return -1;
}

static const preset_t *preset_find(const char *name)
{
    for (size_t i = 0; i < sizeof(PRESETS) / sizeof(PRESETS[0]); i++)
        if (!strcmp(PRESETS[i].name, name))
            return &PRESETS[i];
    return NULL;
}

/* ---- config */
typedef struct {
    char ground_ip[128];
    char camera_host[128];
    char camera_port[8];
    char preset[32];
    int enabled, control_port;
    long min_bitrate; /* kbit/s: the floor */
    int min_fps;      /* the ladder's lowest frame rate */
    int link_ladder;  /* ALINK_LINK_LADDER */
    int thermal;      /* ALINK_THERMAL */
    double buf_clear; /* ALINK_BUF_CLEAR: KB, a line whose buffer peaks at this or more is not clear (0 = off) */
    char temp_profile[128];
} conf_t;

/* the last occurrence of a key wins, as in Config::readConfig */
static void conf_read(conf_t *c)
{
    char camera[128] = "127.0.0.1:80", on[16];
    snprintf(c->preset, sizeof(c->preset), "performance");
    c->enabled = 1;
    c->control_port = 2226;
    c->min_bitrate = 1000;
    c->min_fps = 15;
    c->link_ladder = 1;
    c->thermal = 1;
    c->buf_clear = 100;
    snprintf(c->temp_profile, sizeof(c->temp_profile), "/etc/temp_profile.conf");
    FILE *f = fopen(MASINA_CONF, "r");
    if (f) {
        char buf[256];
        while (fgets(buf, sizeof(buf), f)) {
            sscanf(buf, "GROUND_IP=%127s", c->ground_ip);
            sscanf(buf, "ALINK_CAMERA=%127s", camera);
            sscanf(buf, "ALINK_PRESET=%31s", c->preset);
            sscanf(buf, "ALINK_MIN_BITRATE=%ld", &c->min_bitrate);
            sscanf(buf, "ALINK_CONTROL_PORT=%d", &c->control_port);
            if (sscanf(buf, "ALINK_ENABLED=%15s", on) == 1 && truthy(on) >= 0)
                c->enabled = truthy(on);
            sscanf(buf, "ALINK_MIN_FPS=%d", &c->min_fps);
            if (sscanf(buf, "ALINK_LINK_LADDER=%15s", on) == 1 && truthy(on) >= 0)
                c->link_ladder = truthy(on);
            if (sscanf(buf, "ALINK_THERMAL=%15s", on) == 1 && truthy(on) >= 0)
                c->thermal = truthy(on);
            sscanf(buf, "ALINK_TEMP_PROFILE=%127s", c->temp_profile);
            sscanf(buf, "ALINK_BUF_CLEAR=%lf", &c->buf_clear);
        }
        fclose(f);
    } else
        fprintf(stderr, "warning: %s not found, using defaults\n", MASINA_CONF);
    char *colon = strrchr(camera, ':');
    snprintf(c->camera_port, sizeof(c->camera_port), "%s", colon ? colon + 1 : "80");
    if (colon) *colon = '\0';
    snprintf(c->camera_host, sizeof(c->camera_host), "%s", camera);
}

/* ---- camera HTTP API */

/* HTTP/1.0 GET on the camera; returns the status code with the body in body, or -1 if it did not answer */
static int http_get(const conf_t *c, const char *path, char *body, size_t size)
{
    struct addrinfo hints = { .ai_family = AF_INET, .ai_socktype = SOCK_STREAM }, *res;
    if (getaddrinfo(c->camera_host, c->camera_port, &hints, &res) != 0)
        return -1;
    int fd = socket(res->ai_family, res->ai_socktype | SOCK_CLOEXEC, 0);
    if (fd < 0) {
        freeaddrinfo(res);
        return -1;
    }
    /* the send timeout also bounds connect() on Linux */
    struct timeval tv = { .tv_sec = HTTP_TIMEOUT };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    int ok = connect(fd, res->ai_addr, res->ai_addrlen) == 0;
    freeaddrinfo(res);

    char buf[8192]; /* /api/v1/iq is ~4 KB */
    size_t n = 0;
    if (ok) {
        int len = snprintf(buf, sizeof(buf), "GET %s HTTP/1.0\r\nHost: %s\r\nConnection: close\r\n\r\n", path, c->camera_host);
        ok = send(fd, buf, len, MSG_NOSIGNAL) == len;
    }
    while (ok && n < sizeof(buf) - 1) {
        ssize_t r = recv(fd, buf + n, sizeof(buf) - 1 - n, 0);
        if (r <= 0)
            break; /* closed by the camera, or timed out */
        n += r;
    }
    close(fd);
    if (n == 0)
        return -1;
    buf[n] = '\0';
    int code;
    if (sscanf(buf, "HTTP/%*s %d", &code) != 1)
        return -1;
    const char *b = strstr(buf, "\r\n\r\n");
    snprintf(body, size, "%s", b ? b + 4 : "");
    return code;
}

/* a camera setting such as video0.bitrate (kbit/s) or video0.fps, or -1. The body may be JSON ({"video0.fps":60},
 * {"video0":{"fps":60}}) or a bare number, so take the first number after the key's last part, else the first one */
static long camera_get(const conf_t *c, const char *key)
{
    char path[64], body[512];
    snprintf(path, sizeof(path), "/api/v1/get?%s", key);
    if (http_get(c, path, body, sizeof(body)) != 200)
        return -1;
    const char *leaf = strrchr(key, '.');
    leaf = leaf ? leaf + 1 : key;
    const char *p = strstr(body, leaf);
    p = p ? p + strlen(leaf) : body;
    p += strcspn(p, "0123456789");
    return *p ? strtol(p, NULL, 10) : -1;
}

static int camera_set(const conf_t *c, const char *key, long value)
{
    char path[80], body[512];
    snprintf(path, sizeof(path), "/api/v1/set?%s=%ld", key, value);
    return http_get(c, path, body, sizeof(body)) == 200;
}

/* not written to the camera's flash where it has /api/v1/live/set, else camera_set */
static int camera_set_live(const conf_t *c, const char *key, long value)
{
    static int no_live;
    char path[80], body[512];
    if (!no_live) {
        snprintf(path, sizeof(path), "/api/v1/live/set?%s=%ld", key, value);
        int code = http_get(c, path, body, sizeof(body));
        if (code == 200)
            return 1;
        if (code != 404)
            return 0;
        no_live = 1; /* older camera API */
    }
    return camera_set(c, key, value);
}

/* the value of `name` in /api/v1/iq ({"name":{...,"value":N}} or {"name":{"value":true}}), -1 if not found */
static int iq_value(const char *body, const char *name)
{
    char pat[48];
    snprintf(pat, sizeof(pat), "\"%s\":{", name);
    const char *p = strstr(body, pat);
    if (!p || !(p = strstr(p, "\"value\":")))
        return -1;
    p += 8;
    if (!strncmp(p, "true", 4)) return 1;
    if (!strncmp(p, "false", 5)) return 0;
    return *p >= '0' && *p <= '9' ? atoi(p) : -1;
}

/* ---- modem_link stats */
typedef struct {
    int has_qdelay, has_queue, has_ul, has_standing, has_trigger, has_cell, has_bmax;
    double qdelay, queue, ul_rate; /* ms, KB, Mbit/s */
    double qdelay_min, queue_min;  /* standing queue: smallest of the interval, ms and KB */
    double queue_max;              /* the interval's peak buffer (ul_buf_max), KB */
    char trigger[48];              /* network rule closest to firing ("A2", "A5@1875/3500/6400") ... */
    double trigger_gap;            /* ... dB before its condition holds (<= 0: holds) */
    double earfcn, pci;            /* serving cell */
} link_t;

/* number after ";key=" in a modem_link line; 0 if missing or NA */
static int kv_num(const char *line, const char *key, double *v)
{
    char pat[32];
    snprintf(pat, sizeof(pat), ";%s=", key);
    const char *p = strstr(line, pat);
    if (!p)
        return 0;
    p += strlen(pat);
    char *end;
    *v = strtod(p, &end);
    return end != p;
}

/* text after ";key=" up to the next ';'; 0 if missing or NA */
static int kv_str(const char *line, const char *key, char *o, size_t size)
{
    char pat[32];
    snprintf(pat, sizeof(pat), ";%s=", key);
    const char *p = strstr(line, pat);
    if (!p)
        return 0;
    p += strlen(pat);
    int n = (int)strcspn(p, ";\r\n");
    if (!n || (n == 2 && !strncmp(p, "NA", 2)))
        return 0;
    snprintf(o, size, "%.*s", n, p);
    return 1;
}

/* interval lines only: event lines (cell_change, summary) carry no queue stats */
static int link_parse(const char *line, link_t *l)
{
    if (strstr(line, ";event=") || !strstr(line, ";qdelay="))
        return 0;
    l->has_qdelay = kv_num(line, "qdelay", &l->qdelay);
    l->has_queue = kv_num(line, "ul_buf", &l->queue) || kv_num(line, "bsr", &l->queue); /* exact buffer if logged */
    l->has_ul = kv_num(line, "ul_rate", &l->ul_rate);
    l->has_standing = kv_num(line, "qdelay_min", &l->qdelay_min);
    l->has_bmax = kv_num(line, "ul_buf_max", &l->queue_max);
    if (l->has_standing && !kv_num(line, "ul_buf_min", &l->queue_min)) /* only bsr on this modem: back from the delay */
        l->queue_min = l->qdelay_min / 1000 * (l->has_ul && l->ul_rate > 0.5 ? l->ul_rate : 0.5) * 1000 / 8; /* KB */
    l->has_trigger = kv_str(line, "trigger", l->trigger, sizeof(l->trigger)) && kv_num(line, "trigger_gap", &l->trigger_gap);
    l->has_cell = kv_num(line, "earfcn", &l->earfcn) && kv_num(line, "pci", &l->pci);
    return 1;
}

/* ---- state and reporting (stdout and, with GROUND_IP, the ground station) */
typedef struct { long kbps; int fps, isp; } level_t; /* one level of the ladder: what the camera gets */

typedef struct {
    int enabled;
    const preset_t *p;
    long current;      /* kbit/s; 0 until the camera has answered */
    long manual;       /* kbit/s to give back: the camera's when modem_alink took over, or someone else's last change */
    int fps, fps_full; /* current frame rate, and the one to give back */
    int camera_ok;     /* -1 until the first poll, so the first failure is reported */
    int was_congested, stats_ok;
    double last_queue; /* KB on the previous stats line */
    double last_change, clear_since, last_stats, fps_retry;
    level_t lv[LV_MAX];   /* the ladder, lv[0] = level lv_lo (the bottom) ... */
    int lv_lo, lv_hi;     /* ... up to lv_hi (the preset's max) */
    int level;            /* the level now */
    int raised;           /* went up a level since the last congested line */
    int ceil, ceil_n;     /* the level the last congestion started at, the how-many-th time in a row (0: none) */
    double ceil_t, ceil_hold; /* its last congested line, and how long after it the levels from there up wait */
    int edge;             /* a network rule is close to firing (EDGE_GAP) */
    int cell;             /* serving cell: 0 not seen yet, 1 there (earfcn, pci), 2 lost */
    double earfcn, pci, grace_until;
    int link_ladder;      /* congestion at the floor goes on down the ladder (ALINK_LINK_LADDER, control port) */
    int fps_cap;          /* frame rate the ladder allows (fps_full when not on it) */
    int isp_floor;        /* the ladder's ISP stage: ISP_OFF, ISP_SOFT, ISP_FULL */
    int isp_saved[ISP_N]; /* the camera's values before it, to put back (-1 unknown) */
    double isp_next;      /* next check that the camera still has the forced values */
    double change_queue, change_t;      /* standing queue (KB) at the last change while congested, and when */
    int temp, therm_fps, therm_level;   /* degrees C (-1 unknown), thermal frame-rate cap (0 none), profile line */
    double therm_next;
    double buf_high_t;    /* last stats line whose buffer peaked at ALINK_BUF_CLEAR or more */
} alink_t;

static int udp_fd = -1;
static struct sockaddr_storage udp_addr;
static socklen_t udp_addrlen;

static void udp_open(const char *host)
{
    if (!*host)
        return;
    struct addrinfo hints = { .ai_family = AF_INET, .ai_socktype = SOCK_DGRAM }, *res;
    if (getaddrinfo(host, GROUND_PORT, &hints, &res) != 0) {
        fprintf(stderr, "warning: cannot resolve GROUND_IP %s, changes are not sent\n", host);
        return;
    }
    udp_fd = socket(res->ai_family, res->ai_socktype | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    memcpy(&udp_addr, res->ai_addr, res->ai_addrlen);
    udp_addrlen = res->ai_addrlen;
    freeaddrinfo(res);
}

static size_t status_core(const alink_t *a, char *o, size_t size)
{
    char tm[16];
    time_t wall = time(NULL);
    strftime(tm, sizeof(tm), "%H:%M:%S", localtime(&wall));
    size_t n = snprintf(o, size, "ALINK;time=%s;enabled=%d;preset=%s;bitrate=%ldkbps;max=%ldkbps;fps=%d;fps_cap=%d;isp_floor=%d;link_ladder=%d",
                        tm, a->enabled, a->p->name, a->current, a->p->max_bitrate, a->fps, a->fps_cap, a->isp_floor, a->link_ladder);
    if (a->temp >= 0 && n < size)
        n += snprintf(o + n, size - n, ";temp=%dC;therm_fps=%d", a->temp, a->therm_fps);
    if (n < size) /* last, so the fields before keep their positions */
        n += snprintf(o + n, size - n, ";level=%d", a->level);
    return n < size ? n : size - 1;
}

static size_t num_or_na(char *o, size_t size, const char *key, int ok, double v, int prec, const char *unit)
{
    return ok ? snprintf(o, size, ";%s=%.*f%s", key, prec, v, unit) : snprintf(o, size, ";%s=NA", key);
}

static void report(const alink_t *a, const char *reason, long prev, const link_t *l)
{
    char line[512];
    size_t n = status_core(a, line, sizeof(line));
    n += snprintf(line + n, sizeof(line) - n, ";prev=%ldkbps;reason=%s", prev, reason);
    if (l) {
        n += num_or_na(line + n, sizeof(line) - n, "qdelay", l->has_qdelay, l->qdelay, 0, "ms");
        n += num_or_na(line + n, sizeof(line) - n, "queue", l->has_queue, l->queue, 1, "KB");
        n += num_or_na(line + n, sizeof(line) - n, "ul_rate", l->has_ul, l->ul_rate, 2, "Mbps");
        n += num_or_na(line + n, sizeof(line) - n, "qdelay_min", l->has_standing, l->qdelay_min, 0, "ms");
        n += num_or_na(line + n, sizeof(line) - n, "queue_min", l->has_standing, l->queue_min, 1, "KB");
        n += snprintf(line + n, sizeof(line) - n, ";trigger=%s", l->has_trigger ? l->trigger : "NA");
        n += num_or_na(line + n, sizeof(line) - n, "trigger_gap", l->has_trigger, l->trigger_gap, 1, "dB");
    }
    if (a->ceil_n && (!strcmp(reason, "congestion") || !strcmp(reason, "recover")))
        n += snprintf(line + n, sizeof(line) - n, ";hold_level=%d;hold_n=%d;hold=%.0fs", a->ceil, a->ceil_n, a->ceil_hold);
    puts(line);
    fflush(stdout);
    if (udp_fd >= 0 && n < sizeof(line) - 1) {
        line[n++] = '\n'; /* newline-terminated like the SSC and modem_link lines */
        sendto(udp_fd, line, n, 0, (struct sockaddr *)&udp_addr, udp_addrlen);
    }
}

/* ---- control */
static void camera_down(alink_t *a, const conf_t *c)
{
    if (a->camera_ok)
        fprintf(stderr, "camera %s:%s not answering\n", c->camera_host, c->camera_port);
    a->camera_ok = 0;
}

/* re-reads the bitrate; a value modem_alink did not set (e.g. from the bitrate slider) is where it carries on from
 * and what it gives back later, and then 1 is returned. Within 2 % it is the camera rounding what modem_alink set. */
static int camera_sync(alink_t *a, const conf_t *c)
{
    long b = camera_get(c, "video0.bitrate");
    if (b <= 0) {
        camera_down(a, c);
        return 0;
    }
    a->camera_ok = 1;
    if (a->fps != a->fps_full) { /* we lowered it: an encoder restart puts the configured rate back */
        long f = camera_get(c, "video0.fps");
        if (f > 0 && f != a->fps)
            a->fps = (int)f; /* the next fps_update sets ours again */
    }
    if (labs(b - a->current) > a->current / 50) {
        long prev = a->current;
        a->current = a->manual = b;
        a->clear_since = -1;
        a->ceil_n = 0;
        if (a->level >= 0) { /* the bitrate level at or below it (the picture levels stay) */
            a->level = 0;
            while (a->level < a->lv_hi && a->lv[a->level + 1 - a->lv_lo].kbps <= b)
                a->level++;
        }
        report(a, "external", prev, NULL);
        return 1;
    }
    a->current = b;
    return 0;
}

static long clamp(const alink_t *a, const conf_t *c, long target)
{
    long hi = a->p->max_bitrate;
    long lo = c->min_bitrate < hi ? c->min_bitrate : hi;
    if (target < lo) target = lo;
    if (target > hi) target = hi;
    return target;
}

/* the frame rate: full, or what the ladder allows (fps_cap), or lower when hot (therm_fps, always). Reported with
 * reason (NULL: the caller reports). Returns 1 if it changed, 0 if not, -1 if the camera refused it. */
static int fps_update_r(alink_t *a, const conf_t *c, const char *reason)
{
    int fps = a->fps_cap > 0 && a->fps_cap < a->fps_full ? a->fps_cap : a->fps_full;
    if (a->therm_fps > 0 && a->therm_fps < fps)
        fps = a->therm_fps;
    if (fps == a->fps || now() < a->fps_retry)
        return 0;
    if (!camera_set_live(c, "video0.fps", fps)) {
        fprintf(stderr, "camera %s:%s did not accept %d fps\n", c->camera_host, c->camera_port, fps);
        a->fps_retry = now() + FPS_RETRY;
        return -1;
    }
    a->fps = fps;
    if (reason)
        report(a, reason, a->current, NULL);
    return 1;
}

static void fps_update(alink_t *a, const conf_t *c) { fps_update_r(a, c, "fps"); }

/* ---- the ladder's ISP stage */

/* sets the forced values the camera does not have (waybeam drops them on every start/reinit) */
static void isp_keep(alink_t *a, const conf_t *c, double t)
{
    if (!a->isp_floor || t < a->isp_next)
        return;
    a->isp_next = t + ISP_EVERY;
    static char body[8192];
    if (http_get(c, "/api/v1/iq", body, sizeof(body)) != 200)
        return; /* camera not up yet: next time */
    for (int i = 0; i < ISP_N; i++) {
        if (!isp_forced(a->isp_floor, i) || iq_value(body, ISP_KEYS[i].iq) == ISP_KEYS[i].floor)
            continue;
        char path[64], reply[256];
        snprintf(path, sizeof(path), "/api/v1/iq/set?%s=%d", ISP_KEYS[i].iq, ISP_KEYS[i].floor);
        if (http_get(c, path, reply, sizeof(reply)) != 200)
            fprintf(stderr, "camera %s:%s did not accept %s=%d\n", c->camera_host, c->camera_port, ISP_KEYS[i].iq,
                    ISP_KEYS[i].floor);
    }
}

/* the ISP stage to a level, the camera's values kept first; what the new level no longer forces is put back (a setting
 * the camera had on auto comes back as a fixed value until waybeam restarts). The caller reports. */
static void isp_set(alink_t *a, const conf_t *c, double t, int level)
{
    static char body[8192];
    int old = a->isp_floor;
    if (level == old)
        return;
    if (!old) {
        int got = http_get(c, "/api/v1/iq", body, sizeof(body)) == 200;
        for (int i = 0; i < ISP_N; i++)
            a->isp_saved[i] = got ? iq_value(body, ISP_KEYS[i].iq) : -1;
    }
    a->isp_floor = level;
    for (int i = 0; i < ISP_N; i++) {
        if (!isp_forced(old, i) || isp_forced(level, i) || a->isp_saved[i] < 0)
            continue;
        char path[64], reply[256];
        snprintf(path, sizeof(path), "/api/v1/iq/set?%s=%d", ISP_KEYS[i].iq, a->isp_saved[i]);
        http_get(c, path, reply, sizeof(reply));
    }
    a->isp_next = 0;
    isp_keep(a, c, t); /* at once */
}

/* ---- the ladder (see the top) */

/* a picture level's frame rate: num/den of the full rate (40 = 2/3, 30 = 1/2 of 60), not below ALINK_MIN_FPS */
static int stage_fps(const alink_t *a, const conf_t *c, int num, int den)
{
    int f = a->fps_full * num / den;
    return f < c->min_fps ? c->min_fps : f;
}

static const level_t *lv(const alink_t *a, int k) { return &a->lv[k - a->lv_lo]; }

/* the levels for the preset, the camera's full frame rate and link_ladder; a->level is clamped into them */
static void ladder_build(alink_t *a, const conf_t *c)
{
    level_t s[LV_MAX]; /* top first */
    int n = 0, up;
    long lo = clamp(a, c, 0), hi = a->p->max_bitrate;
    for (int k = LV_UP; k >= 0 && n < LV_MAX; k--) {
        long b = k == LV_UP ? hi : k == 0 ? lo : (lo + (hi - lo) * k / LV_UP + 25) / 50 * 50;
        if (!n || b != s[n - 1].kbps)
            s[n++] = (level_t){ b, a->fps_full, ISP_OFF };
    }
    up = n; /* levels 0 and up */
    if (a->link_ladder) {
        level_t pic[3 + FPS_NSTEPS];
        int np = 0;
        pic[np++] = (level_t){ lo, stage_fps(a, c, 2, 3), ISP_SOFT };
        pic[np++] = (level_t){ lo, stage_fps(a, c, 2, 3), ISP_FULL };
        pic[np++] = (level_t){ lo, stage_fps(a, c, 1, 2), ISP_FULL };
        for (int i = 3; i < FPS_NSTEPS; i++)
            if (fps_step(a->fps_full, i) >= c->min_fps)
                pic[np++] = (level_t){ lo, fps_step(a->fps_full, i), ISP_FULL };
        for (int i = 0; i < np && n < LV_MAX; i++) /* not twice the same (ALINK_MIN_FPS above a step) */
            if (pic[i].fps != s[n - 1].fps || pic[i].isp != s[n - 1].isp)
                s[n++] = pic[i];
    }
    a->lv_hi = up - 1;
    a->lv_lo = up - n;
    for (int i = 0; i < n; i++)
        a->lv[i] = s[n - 1 - i];
    if (a->level > a->lv_hi) a->level = a->lv_hi;
    if (a->level < a->lv_lo) a->level = a->lv_lo;
}

/* the bitrate level at or below kbps (0 below the floor) */
static int level_of(const alink_t *a, long kbps)
{
    int k = 0;
    while (k < a->lv_hi && lv(a, k + 1)->kbps <= kbps)
        k++;
    return k;
}

static int eff_fps(const alink_t *a, int fps) { return a->therm_fps > 0 && a->therm_fps < fps ? a->therm_fps : fps; }

/* the next level up (dir 1) or down (-1) that changes something on the camera (a frame rate above the thermal cap
 * does not), the current one if there is none */
static int level_next(const alink_t *a, int dir)
{
    const level_t *cur = lv(a, a->level);
    for (int k = a->level + dir; k >= a->lv_lo && k <= a->lv_hi; k += dir) {
        const level_t *s = lv(a, k);
        if (s->kbps != cur->kbps || s->isp != cur->isp || eff_fps(a, s->fps) != eff_fps(a, cur->fps))
            return k;
    }
    return a->level;
}

/* puts level k on the camera: bitrate, ISP stage, frame rate (under the thermal cap). Returns 1 if done. */
static int level_set(alink_t *a, const conf_t *c, double t, int k, const char *reason, const link_t *l)
{
    if (k > a->lv_hi) k = a->lv_hi;
    if (k < a->lv_lo) k = a->lv_lo;
    /* re-read first, so a bitrate someone else set since the last poll is not overwritten */
    if (camera_sync(a, c))
        return 0;
    const level_t *s = lv(a, k);
    long prev = a->current;
    int changed = k != a->level || s->kbps != a->current || s->isp != a->isp_floor || s->fps != a->fps_cap;
    /* live: /api/v1/set makes waybeam save its whole config, a lowered frame rate with it (it stayed at 15) */
    if (s->kbps != a->current && !camera_set_live(c, "video0.bitrate", s->kbps)) {
        fprintf(stderr, "camera %s:%s did not accept bitrate %ld\n", c->camera_host, c->camera_port, s->kbps);
        return 0;
    }
    a->current = s->kbps;
    a->level = k;
    isp_set(a, c, t, s->isp);
    a->fps_cap = s->fps;
    fps_update_r(a, c, NULL);
    a->last_change = t;
    if (changed)
        report(a, reason, prev, l);
    return 1;
}

/* reads the camera: what it has now is what gets given back later. When enabled, its bitrate goes to the level at or
 * below it (the preset's max if above). */
static void camera_attach(alink_t *a, const conf_t *c, const char *reason)
{
    long b = camera_get(c, "video0.bitrate");
    if (b <= 0) {
        camera_down(a, c);
        return;
    }
    long f = camera_get(c, "video0.fps");
    a->camera_ok = 1;
    a->current = a->manual = b;
    int cam_fps = f > 0 ? (int)f : FPS_DEFAULT;
    /* the camera may be at a rate we lowered (thermal, also while disabled): that is not its full rate */
    if (!(a->fps_full > 0 && cam_fps == a->fps && a->fps < a->fps_full))
        a->fps_full = cam_fps;
    a->fps = cam_fps;
    a->fps_cap = a->fps_full;
    a->was_congested = 0;
    a->clear_since = -1;
    a->ceil_n = 0;
    ladder_build(a, c);
    a->level = level_of(a, b);
    report(a, reason, b, NULL);
    if (a->enabled)
        level_set(a, c, now(), a->level, "max", NULL);
}

/* gives the camera back what it had when modem_alink took over, or someone else's last change */
static void release(alink_t *a, const conf_t *c, const char *reason)
{
    if (!a->current)
        return;
    long prev = a->current;
    camera_sync(a, c); /* a change from someone else just now is what stays */
    if (a->current != a->manual && camera_set_live(c, "video0.bitrate", a->manual))
        a->current = a->manual;
    a->fps_cap = a->fps_full;
    isp_set(a, c, now(), ISP_OFF);
    /* the frame rate goes back too, but not above the thermal cap while modem_alink keeps running */
    int back = strcmp(reason, "exit") && a->therm_fps > 0 && a->therm_fps < a->fps_full ? a->therm_fps : a->fps_full;
    if (a->fps != back && camera_set_live(c, "video0.fps", back))
        a->fps = back;
    report(a, reason, prev, NULL);
}

/* the network's view of the link from modem_link's trigger and serving cell: sets a->edge, a->cell, a->grace_until */
static void link_state(alink_t *a, const link_t *l, double t)
{
    /* entered at EDGE_GAP, left 1 dB above it so a gap hovering at the threshold does not report on every line */
    int edge = l->has_trigger && strncmp(l->trigger, "A1", 2) && l->trigger_gap <= EDGE_GAP + (a->edge ? 1 : 0);
    if (edge && !a->edge)
        report(a, "edge", a->current, l);
    a->edge = edge;
    if (l->has_cell) {
        if (a->cell == 2 || (a->cell == 1 && (l->earfcn != a->earfcn || l->pci != a->pci))) {
            a->grace_until = t + HO_GRACE;
            report(a, a->cell == 2 ? "service" : "handover", a->current, l);
        }
        a->cell = 1;
        a->earfcn = l->earfcn;
        a->pci = l->pci;
    } else if (a->cell == 1) {
        a->cell = 2;
        report(a, "no_service", a->current, l);
    }
}

/* ---- thermal throttling */
typedef struct { int min, max, fps; double scale, update; } therm_line_t;

/* /etc/temp_profile.conf: "<min>-<max> <fps|-> <scale|-> <update s>"; built-in default if missing */
static int therm_profile(const conf_t *c, therm_line_t *p)
{
    int n = 0;
    FILE *f = fopen(c->temp_profile, "r");
    if (f) {
        char line[160], fps[16], scale[16], upd[16];
        int lo, hi;
        while (n < THERM_MAX && fgets(line, sizeof(line), f)) {
            if (line[0] == '#' || line[0] == '\n')
                continue;
            int k = sscanf(line, "%d-%d %15s %15s %15s", &lo, &hi, fps, scale, upd);
            if (k < 2) {
                k = sscanf(line, "%d%*[+-] %15s %15s %15s", &lo, fps, scale, upd);
                hi = 9999;
                if (k < 1) continue;
                k++;
            }
            p[n].min = lo;
            p[n].max = hi;
            p[n].fps = k >= 3 && strcmp(fps, "-") ? atoi(fps) : 0;
            p[n].scale = k >= 4 && strcmp(scale, "-") ? atof(scale) : 0;
            p[n].update = k >= 5 && strcmp(upd, "-") ? atof(upd) : 5;
            n++;
        }
        fclose(f);
    }
    if (!n) { /* the profile the camera ships with */
        const therm_line_t def[] = { { 0, 70, 0, 1, 5 }, { 70, 80, 0, 0.5, 5 }, { 80, 85, 15, 0, 5 }, { 85, 999, 3, 0, 5 } };
        memcpy(p, def, sizeof(def));
        n = sizeof(def) / sizeof(def[0]);
    }
    return n;
}

/* every profile `update` s (5 s at first): the temperature's band caps the frame rate (therm_fps) */
static void thermal(alink_t *a, const conf_t *c, double t)
{
    if (!c->thermal || t < a->therm_next)
        return;
    a->therm_next = t + 5;
    FILE *f = fopen(THERM_TEMP, "r");
    if (!f)
        return;
    char buf[64];
    int temp = -1;
    if (fgets(buf, sizeof(buf), f)) {
        char *p = buf + strcspn(buf, "0123456789");
        if (*p) temp = atoi(p);
    }
    fclose(f);
    if (temp < 0)
        return;
    a->temp = temp;
    therm_line_t prof[THERM_MAX];
    int n = therm_profile(c, prof), level = -1;
    for (int i = 0; i < n; i++)
        if (temp >= prof[i].min && temp <= prof[i].max) {
            level = i;
            break;
        }
    if (level < 0)
        return;
    /* cooler band: only once THERM_HYST below the hotter one, so a temperature on the edge does not flap */
    if (a->therm_level >= 0 && level < a->therm_level && a->therm_level < n && temp > prof[a->therm_level].min - THERM_HYST)
        level = a->therm_level;
    a->therm_next = t + (prof[level].update > 0 ? prof[level].update : 5);
    int fps = prof[level].fps > 0 ? prof[level].fps
            : prof[level].scale > 0 && prof[level].scale < 1 ? (int)(a->fps_full * prof[level].scale) : 0;
    if (fps >= a->fps_full)
        fps = 0;
    a->therm_level = level;
    if (fps != a->therm_fps) {
        a->therm_fps = fps;
        if (fps_update_r(a, c, "thermal") == 0)
            report(a, "thermal", a->current, NULL); /* the cap changed without changing the frame rate */
    }
}

/* a congestion after a level up (or the first one, or after CEIL_MEMORY s without): remembers the level it started at.
 * At that level or lower, soon after the last one: the same again, the wait before trying it doubles. */
static void congestion_start(alink_t *a, double t)
{
    int again = a->ceil_n > 0 && t - a->ceil_t < CEIL_MEMORY && a->level <= a->ceil;
    a->ceil_n = again ? a->ceil_n + 1 : 1;
    a->ceil = a->level;
    a->ceil_hold = CEIL_HOLD;
    for (int i = 1; i < a->ceil_n && a->ceil_hold < CEIL_HOLD_MAX; i++)
        a->ceil_hold *= 2;
    if (a->ceil_hold > CEIL_HOLD_MAX)
        a->ceil_hold = CEIL_HOLD_MAX;
}

static void control(alink_t *a, const conf_t *c, const link_t *l, double t)
{
    const preset_t *p = a->p;
    link_state(a, l, t);
    int grace = t < a->grace_until, hold_up = a->edge || grace || a->cell == 2;
    int congested, clear;
    double drain_kb; /* what has to be drained: the standing queue (a keyframe spike drains by itself) */
    if (l->has_standing) {
        congested = (l->qdelay_min >= p->qmin_high && l->queue_min >= p->qbytes_min) ||
                    (p->qbytes_high > 0 && l->queue_min >= p->qbytes_high);
        clear = l->qdelay_min < p->qmin_clear || l->queue_min < p->qbytes_clear;
        drain_kb = l->queue_min;
    } else { /* older modem_link: interval average */
        congested = l->has_queue && ((l->has_qdelay && l->qdelay >= p->qdelay_high && l->queue >= p->qbytes_min) ||
                                     (p->qbytes_high > 0 && l->queue >= p->qbytes_high));
        clear = !l->has_queue || l->queue < p->qbytes_clear || (l->has_qdelay && l->qdelay < p->qdelay_clear);
        drain_kb = l->queue;
    }
    if (c->buf_clear > 0 && l->has_bmax && l->queue_max >= c->buf_clear)
        a->buf_high_t = t;
    if (t - a->buf_high_t < BUF_QUIET)
        clear = 0; /* the buffer peaked high (ALINK_BUF_CLEAR) within BUF_QUIET s: nothing goes back up yet */
    if (a->current > p->max_bitrate) {
        level_set(a, c, t, a->lv_hi, "max", l); /* someone else set more than the preset allows */
    } else if (congested) {
        a->clear_since = -1;
        if (!a->was_congested) { /* the queue the drain check starts from */
            a->change_queue = drain_kb;
            a->change_t = t;
            if (a->raised || !a->ceil_n || t - a->ceil_t >= CEIL_MEMORY)
                congestion_start(a, t); /* not while it is still the same congestion (no level up since) */
            a->raised = 0;
        }
        a->ceil_t = t;
        /* nothing while the standing queue is on course to be gone within LADDER_DRAIN s since the last change: the
         * queue decides, not the uplink rate (a high rate with a standing queue never read as too much) */
        double since = t - a->change_t, fell = a->change_queue - drain_kb;
        int draining = fell > 0 && since > 0 && drain_kb / (fell / since) <= LADDER_DRAIN;
        int to = level_next(a, -1);
        if (a->level > 0) {
            /* bitrate levels: straight to the one the link carries (with a queue waiting the modem sends all the link
             * gives it), but not below cut_floor of the bitrate in one go */
            double aim = l->has_ul ? l->ul_rate * 1000 * p->ul_share - drain_kb * 8 / p->drain : 0; /* kbit/s */
            while (l->has_ul && to > 0 && lv(a, to)->kbps > aim && lv(a, to - 1)->kbps >= a->current * p->cut_floor)
                to--;
            if (t - a->last_change < MIN_GAP)
                to = a->level;
        } else if (t - a->last_change < p->ladder_gap)
            to = a->level; /* picture levels: one per ladder_gap */
        if (!draining && !grace && to < a->level && level_set(a, c, t, to, "congestion", l)) {
            a->change_t = t;
            a->change_queue = drain_kb;
        }
    } else if (clear) {
        if (a->clear_since < 0)
            a->clear_since = t;
        int to = level_next(a, 1);
        if (a->ceil_n && t - a->ceil_t < a->ceil_hold && to >= a->ceil)
            to = a->level; /* not yet back where the last congestion started */
        if (!hold_up && to > a->level && t - a->clear_since >= p->up_after && t - a->last_change >= p->up_gap &&
            level_set(a, c, t, to, "recover", l))
            a->raised = 1;
    } else
        a->clear_since = -1;
    a->was_congested = congested;
    a->last_queue = l->has_standing ? l->queue_min : l->has_queue ? l->queue : 0;
    fps_update(a, c); /* also follows a bitrate someone else set */
}

/* ---- control port: HTTP or UDP, "enable=1&preset=quality" or "enable=1;preset=quality"; keys may be prefixed
 * "alink.", words without '=' (an "ALINK" prefix, "status") are ignored. Returns 0 if something was not understood. */
static int command(alink_t *a, const conf_t *c, char *q)
{
    int ok = 1;
    char *save, *tok;
    for (tok = strtok_r(q, "&; \r\n", &save); tok; tok = strtok_r(NULL, "&; \r\n", &save)) {
        char *v = strchr(tok, '=');
        if (!v)
            continue;
        *v++ = '\0';
        if (!strncmp(tok, "alink.", 6))
            tok += 6;
        if (!strcmp(tok, "enable") || !strcmp(tok, "enabled")) {
            int on = truthy(v);
            if (on < 0) {
                ok = 0;
            } else if (on && !a->enabled) {
                a->enabled = 1;
                camera_attach(a, c, "enable");
            } else if (!on && a->enabled) {
                a->enabled = 0;
                release(a, c, "disable");
            }
        } else if (!strcmp(tok, "link_ladder")) {
            int on = truthy(v);
            if (on < 0) {
                ok = 0;
            } else if (on != a->link_ladder) {
                int k = a->level;
                a->link_ladder = on;
                ladder_build(a, c); /* the picture levels come or go */
                if (a->enabled && a->current && k < a->lv_lo)
                    level_set(a, c, now(), a->lv_lo, "link_ladder_off", NULL); /* was on a picture level */
                else
                    report(a, on ? "link_ladder_on" : "link_ladder_off", a->current, NULL);
            }
        } else if (!strcmp(tok, "preset")) {
            const preset_t *p = preset_find(v);
            if (!p) {
                ok = 0;
            } else if (p != a->p) {
                a->p = p;
                ladder_build(a, c); /* other bitrate levels: the one at or below the bitrate now */
                if (a->current && a->level >= 0)
                    a->level = level_of(a, a->current);
                a->ceil_n = 0;
                report(a, "preset", a->current, NULL);
                if (a->enabled && a->current)
                    level_set(a, c, now(), a->level, "max", NULL);
            }
        } else
            ok = 0;
    }
    return ok;
}

static size_t status_reply(const alink_t *a, int ok, char *o, size_t size)
{
    size_t n = status_core(a, o, size);
    n += snprintf(o + n, size - n, ";manual=%ldkbps%s\n", a->manual, ok ? "" : ";error=bad_command");
    return n < size ? n : size - 1;
}

static int ctl_tcp = -1, ctl_udp = -1;

static void control_open(int port)
{
    struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(port), .sin_addr.s_addr = htonl(INADDR_ANY) };
    int one = 1;
    ctl_tcp = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (ctl_tcp >= 0)
        setsockopt(ctl_tcp, SOL_SOCKET, SO_REUSEADDR, &one, sizeof(one));
    if (ctl_tcp < 0 || bind(ctl_tcp, (struct sockaddr *)&addr, sizeof(addr)) < 0 || listen(ctl_tcp, 4) < 0) {
        perror("control port (HTTP)");
        if (ctl_tcp >= 0) close(ctl_tcp);
        ctl_tcp = -1;
    }
    ctl_udp = socket(AF_INET, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (ctl_udp < 0 || bind(ctl_udp, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("control port (UDP)");
        if (ctl_udp >= 0) close(ctl_udp);
        ctl_udp = -1;
    }
}

/* one request per connection: "GET /anything?query HTTP/1.x" */
static void control_http(alink_t *a, const conf_t *c)
{
    int fd = accept4(ctl_tcp, NULL, NULL, SOCK_CLOEXEC);
    if (fd < 0)
        return;
    /* a client that connects and says nothing must not hold up the control loop for long */
    struct timeval tv = { .tv_usec = 500000 };
    setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
    setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
    char req[1024];
    ssize_t n = recv(fd, req, sizeof(req) - 1, 0);
    if (n > 0) {
        req[n] = '\0';
        req[strcspn(req, "\r\n")] = '\0'; /* request line only */
        char *q = strchr(req, '?'), *end;
        if (q && (end = strchr(q, ' ')))
            *end = '\0';
        int ok = !q || command(a, c, q + 1);
        char status[320], resp[512];
        status_reply(a, ok, status, sizeof(status));
        int len = snprintf(resp, sizeof(resp), "HTTP/1.0 %s\r\nContent-Type: text/plain\r\nConnection: close\r\n\r\n%s",
                           ok ? "200 OK" : "400 Bad Request", status);
        send(fd, resp, len, MSG_NOSIGNAL);
    }
    close(fd);
}

static void control_udp(alink_t *a, const conf_t *c)
{
    char buf[512], status[320];
    struct sockaddr_storage from;
    socklen_t fromlen = sizeof(from);
    ssize_t n;
    while ((n = recvfrom(ctl_udp, buf, sizeof(buf) - 1, MSG_DONTWAIT, (struct sockaddr *)&from, &fromlen)) > 0) {
        buf[n] = '\0';
        int ok = command(a, c, buf);
        size_t len = status_reply(a, ok, status, sizeof(status));
        sendto(ctl_udp, status, len, 0, (struct sockaddr *)&from, fromlen);
        fromlen = sizeof(from);
    }
}

int main(int argc, char **argv)
{
    static conf_t c;
    conf_read(&c);
    static alink_t a = { .camera_ok = -1, .stats_ok = 1, .last_change = -1e9, .clear_since = -1, .buf_high_t = -1e9,
                         .temp = -1, .therm_level = -1 };
    const char *name = argc > 1 ? argv[1] : c.preset;
    if (!(a.p = preset_find(name))) {
        fprintf(stderr, "unknown preset %s (performance, balanced, quality), using performance\n", name);
        a.p = preset_find("performance");
    }
    a.enabled = c.enabled;
    a.link_ladder = c.link_ladder;
    udp_open(c.ground_ip);

    int in = socket(AF_INET, SOCK_DGRAM | SOCK_CLOEXEC, 0);
    struct sockaddr_in addr = { .sin_family = AF_INET, .sin_port = htons(ALINK_PORT), .sin_addr.s_addr = htonl(INADDR_LOOPBACK) };
    if (in < 0 || bind(in, (struct sockaddr *)&addr, sizeof(addr)) < 0) {
        perror("bind 127.0.0.1:2225");
        return 1;
    }
    control_open(c.control_port);
    struct sigaction sa = { .sa_handler = on_sig }; /* no SA_RESTART: select() returns EINTR */
    sigaction(SIGINT, &sa, NULL);
    sigaction(SIGTERM, &sa, NULL);

    double next_get = 0;
    a.last_stats = now();
    while (!stop) {
        fd_set rd;
        FD_ZERO(&rd);
        FD_SET(in, &rd);
        int maxfd = in;
        if (ctl_tcp >= 0) {
            FD_SET(ctl_tcp, &rd);
            if (ctl_tcp > maxfd) maxfd = ctl_tcp;
        }
        if (ctl_udp >= 0) {
            FD_SET(ctl_udp, &rd);
            if (ctl_udp > maxfd) maxfd = ctl_udp;
        }
        struct timeval tv = { .tv_usec = 250000 };
        int r = select(maxfd + 1, &rd, NULL, NULL, &tv);
        double t = now();
        if (t >= next_get) {
            if (!a.current)
                camera_attach(&a, &c, "start"); /* until the camera has answered once; it may start after us */
            else
                camera_sync(&a, &c);
            next_get = t + GET_EVERY;
        }
        if (r > 0 && FD_ISSET(in, &rd)) {
            /* only the newest line counts if several arrived while a camera request was in flight */
            char line[4096];
            ssize_t n;
            link_t l, latest = { 0 };
            int have = 0;
            while ((n = recv(in, line, sizeof(line) - 1, MSG_DONTWAIT)) > 0) {
                line[n] = '\0';
                if (link_parse(line, &l)) {
                    latest = l;
                    have = 1;
                }
            }
            if (have) {
                a.last_stats = t;
                a.stats_ok = 1;
                if (a.enabled && a.current)
                    control(&a, &c, &latest, t);
            }
        }
        if (r > 0 && ctl_tcp >= 0 && FD_ISSET(ctl_tcp, &rd))
            control_http(&a, &c);
        if (r > 0 && ctl_udp >= 0 && FD_ISSET(ctl_udp, &rd))
            control_udp(&a, &c);
        if (a.current)
            thermal(&a, &c, t); /* also while disabled: it protects the camera */
        isp_keep(&a, &c, t);
        if (a.enabled && a.current && a.stats_ok && t - a.last_stats >= STATS_TIMEOUT) {
            a.stats_ok = 0;
            report(&a, "no_data", a.current, NULL); /* the bitrate stays where it is until stats come back */
        }
    }
    if (a.enabled)
        release(&a, &c, "exit");
    return 0;
}
