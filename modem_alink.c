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
 * Every value that steers it comes from the presets file (/etc/alink_presets.conf, the repo's alink_presets.conf;
 * nothing is built in), read again within 3 s of a change: [settings] (the thresholds and timings) and one section
 * per preset, its ladder as one row per level (and any settings it sets itself):
 *   [performance-low]
 *   # level  kbit/s  fps  despike  sharpness  color      fps <= 1: share of the camera's rate, above 1: fps
 *      6     4000    1    -        -          -          despike, sharpness: the camera's value; color 1 / 0 (gray)
 *      ...                                               "-": the camera's own
 *      1     1000    1    -        -          -
 *      0     1000    1    15       0          -
 *     -1     1000    40   15       0          -
 *     -2     1000    40   15       0          0
 * The ladder: cheapest at the bottom, the preset's max at the top. With link_ladder off (ALINK_LINK_LADDER) it ends
 * above the first level with a lower frame rate or a forced camera value. A level that would change nothing on the
 * camera (a frame rate above the thermal cap) is passed in the same step.
 *   congested -> down. A bitrate step: straight to the highest level the link carries (ul_share of the uplink rate,
 *                minus enough to empty the queue within `drain` s), at least one level, not below cut_floor of the
 *                bitrate in one go, one change per min_gap. A picture level: one per ladder_gap. Nothing while the
 *                standing queue is on course to be gone within drain_wait s since the last change (the last change is
 *                doing it): the queue decides, not the uplink rate. Going by the rate rather than by whether the
 *                queue shrinks also works when only bsr is there (tops out at 150 KB).
 *   clear     -> up one level per up_gap s once clear for up_after s. Nothing queued counts as clear.
 *   otherwise -> hold.
 * Each congestion remembers the level it started at; from there up the levels wait `hold` s after its last congested
 * line. Climbing back and congesting again at that level or lower within hold_memory s doubles the wait (up to
 * hold_max); hold_memory s without congestion is a fresh start. So a level the link cannot carry is tried less and
 * less often instead of every few seconds.
 * The network's own rules (modem_link's trigger fields: the measurement rule closest to firing) say when the link is
 * about to change:
 *   edge      -> a rule within edge_gap dB of firing (A2 band search, A3/A5 handover, the last-resort A2 before a
 *                release; not A1, the signal getting better): no raising, the link it would probe is about to go.
 *                Cuts still happen, at the cell edge the uplink is short of transmit power.
 *   handover  -> for handover_grace s after the serving cell changes (a handover, or service back after a release) no
 *                change: the queue the switch built drains on the new cell, which is usually the better one.
 *   no service-> no serving cell (radio link lost, released): no raising. The queue fields are NA then, which the
 *                interval-average fallback would read as clear.
 * Each is reported once when it starts (reason=edge / handover / no_service / service).
 *
 * Only the link decides (the standing queue); what the camera actually sends is not looked at. The camera's own ISP
 * values are kept and put back; while forced they are set again every ISP_EVERY s (waybeam loses them on every
 * restart). Bitrate and frame rate go through /api/v1/live/set (not written to flash) where the camera has it. Every
 * report carries level=; congestion and recover lines also the remembered level (hold_level=, hold_n=, hold= s).
 * Without a usable presets file it does not touch the bitrate (reason=no_presets) until one is there; a changed file
 * with an error is not used, the previous one stays (reason=presets_error, the line on stderr).
 *
 * Thermal: the SoC temperature (/sys/devices/virtual/mstar/msys/TEMP_R) caps the frame rate by /etc/temp_profile.conf
 * ("<min>-<max> <fps|-> <scale of the full rate|-> <update s>", first matching line; the camera's own profile if
 * missing), back up THERM_HYST degrees below the hotter band. This wins over everything (the ladder too) and also
 * works while disabled (replaces the thermal-throttle script).
 *
 * While enabled it owns the bitrate: a change from someone else (e.g. the ground station's bitrate slider) is where it
 * carries on from. The bitrate and frame rate the camera had when modem_alink took over, or the last change from
 * someone else, are restored when it is disabled or stops. No stats for 3 s: the bitrate is held.
 *
 * Control on port 2226 (all interfaces), HTTP or UDP: enable=0|1, preset=<a preset in the file> and link_ladder=0|1,
 * keys optionally prefixed "alink.". Both answer with a status line (ALINK;...;enabled=1;preset=...;bitrate=...).
 *   curl 'http://<drone>:2226/?preset=performance-low&enable=1'       any path; no query = status only
 *   echo 'preset=quality;enable=1' | nc -u -w1 <drone> 2226
 *
 * /etc/masina.conf: ALINK_ENABLED=true|false (default true), ALINK_PRESET (default performance-low; the file's
 * first preset if it has none of that name), ALINK_PRESETS=<path> (default /etc/alink_presets.conf),
 * ALINK_CAMERA=host[:port] (default 127.0.0.1:80), ALINK_LINK_LADDER=true|false (default true),
 * ALINK_THERMAL=true|false (default true), ALINK_TEMP_PROFILE=<path> (default /etc/temp_profile.conf),
 * ALINK_CONTROL_PORT (default 2226), GROUND_IP: every change is sent there on port 2224 as
 * "ALINK;time=...;enabled=...;preset=...;bitrate=...;...;reason=...". ALINK_MIN_BITRATE, ALINK_MIN_FPS and
 * ALINK_BUF_CLEAR are in the presets file now (the ladder's levels, buf_clear) and ignored here with a warning.
 *
 * usage: modem_alink [preset]      SIGINT/SIGTERM gives the camera back and exits
 */
#define _GNU_SOURCE
#include <ctype.h>
#include <netdb.h>
#include <netinet/in.h>
#include <signal.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/select.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <time.h>
#include <unistd.h>

#define MASINA_CONF "/etc/masina.conf"
#define GROUND_PORT "2224"
#define ALINK_PORT 2225 /* modem_link's lines arrive here on 127.0.0.1 */

#define LV_MAX 24         /* levels per preset */
#define PRESETS_MAX 8
#define FPS_DEFAULT 60    /* if the camera does not say */
#define FPS_RETRY 10.0    /* s before trying again after the camera refused a frame rate */
#define GET_EVERY 3.0     /* s between camera polls and presets file checks */
#define STATS_TIMEOUT 3.0 /* s without stats before reporting no_data */
#define HTTP_TIMEOUT 1    /* s */
#define ISP_EVERY 3.0     /* s between checks that the camera still has the forced ISP values */
#define ISP_N 3
#define THERM_TEMP "/sys/devices/virtual/mstar/msys/TEMP_R"
#define THERM_HYST 2      /* degrees below a band before going back up from it */
#define THERM_MAX 16      /* profile lines */

/* the camera's ISP values a level can force (/api/v1/iq): the despike, sharpness and color columns of the ladder */
static const char *ISP_KEYS[ISP_N] = { "nr_despike", "sharpness", "color_to_gray" };
typedef struct { unsigned mask; int v[ISP_N]; } isp_t; /* forced keys (bit i) and their values; others: the camera's */

static int isp_eq(const isp_t *x, const isp_t *y)
{
    if (x->mask != y->mask)
        return 0;
    for (int i = 0; i < ISP_N; i++)
        if (x->mask >> i & 1 && x->v[i] != y->v[i])
            return 0;
    return 1;
}

/* for the status: 0 nothing forced, 1 despike / sharpness, 2 grayscale */
static int isp_stage(const isp_t *x) { return x->mask & 4 && x->v[2] ? 2 : x->mask ? 1 : 0; }

/* ---- presets, from the presets file (see the repo's alink_presets.conf): nothing built in */
typedef struct { int n; long kbps; double fps; isp_t isp; } level_spec_t; /* fps <= 1: share of the camera's rate */

typedef struct {
    char name[32];
    double qmin_high, qbytes_min, qbytes_high; /* congested: standing queue >= qmin_high ms with >= qbytes_min KB, or
                                                * >= qbytes_high KB whatever the delay (0 = off) */
    double qmin_clear, qbytes_clear;   /* clear: standing queue < qmin_clear ms or < qbytes_clear KB */
    double qdelay_high, qdelay_clear;  /* older modem_link without the standing queue: the interval average */
    double ul_share, drain, cut_floor; /* a bitrate step down: to the level that carries ul_share of the uplink rate,
                                        * minus the queue over drain s, not below cut_floor of the bitrate in one go */
    double min_gap, ladder_gap;        /* s between changes down; between picture levels down */
    double drain_wait;                 /* s: no change down while the standing queue is on course to be gone in this */
    double up_after, up_gap;           /* up one level per up_gap s once clear for up_after s */
    double hold, hold_max, hold_memory; /* hold below a failed level (see the top) */
    double handover_grace, edge_gap;   /* s without changes after a cell change; dB of a rule that stops raising */
    double buf_clear, buf_quiet;       /* KB peak buffer (0 = off) that stops raising for buf_quiet s */
    unsigned set;                      /* the keys given (bit per PKEYS entry) */
    level_spec_t lv[LV_MAX];           /* the ladder, top first once checked */
    int nlv;
    long max_kbps;                     /* the top level's bitrate */
} preset_t;

#define PK(f) { #f, offsetof(preset_t, f) }
static const struct { const char *key; size_t off; } PKEYS[] = {
    PK(qmin_high), PK(qbytes_min), PK(qbytes_high), PK(qmin_clear), PK(qbytes_clear), PK(qdelay_high),
    PK(qdelay_clear), PK(ul_share), PK(drain), PK(cut_floor), PK(min_gap), PK(ladder_gap), PK(drain_wait),
    PK(up_after), PK(up_gap), PK(hold), PK(hold_max), PK(hold_memory), PK(handover_grace), PK(edge_gap),
    PK(buf_clear), PK(buf_quiet),
};
#define NPKEYS (int)(sizeof(PKEYS) / sizeof(PKEYS[0]))

static preset_t presets[PRESETS_MAX];
static int npresets;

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
    for (int i = 0; i < npresets; i++)
        if (!strcmp(presets[i].name, name))
            return &presets[i];
    return NULL;
}

/* a ladder row "<level> <kbit/s> <fps> <despike> <sharpness> <color>": fps <= 1 a share of the camera's rate (0.75 of
 * 60 = 45), above 1 frames per second; despike / sharpness the camera's values, color 1 or 0 (grayscale); "-" keeps
 * the camera's own. Replaces a row of the same level. */
static int level_row(preset_t *p, const char *s)
{
    level_spec_t v = { 0 };
    char fps[16], col[ISP_N][16], *end;
    if (sscanf(s, "%d %ld %15s %15s %15s %15s", &v.n, &v.kbps, fps, col[0], col[1], col[2]) != 6 || v.kbps <= 0)
        return 0;
    v.fps = strtod(fps, &end);
    if (*end || v.fps <= 0)
        return 0;
    for (int i = 0; i < ISP_N; i++) {
        if (!strcmp(col[i], "-"))
            continue;
        long x = strtol(col[i], &end, 10);
        if (*end || x < 0 || (i == 2 && x > 1))
            return 0;
        v.isp.mask |= 1u << i;
        v.isp.v[i] = i == 2 ? !x : (int)x; /* color 0 = color_to_gray 1 */
    }
    int i = 0;
    while (i < p->nlv && p->lv[i].n != v.n) i++;
    if (i == LV_MAX) return 0;
    p->lv[i] = v;
    if (i == p->nlv) p->nlv++;
    return 1;
}

/* a preset as read: every key given, a ladder numbered without gaps whose bitrate never goes up on the way down;
 * sorts the ladder top first. 0 (the reason on stderr) if it cannot be used. */
static int preset_check(preset_t *p, const char *path)
{
    for (int k = 0; k < NPKEYS; k++)
        if (!(p->set >> k & 1)) {
            fprintf(stderr, "%s: [%s] has no %s\n", path, p->name, PKEYS[k].key);
            return 0;
        }
    if (!p->nlv) {
        fprintf(stderr, "%s: [%s] has no levels\n", path, p->name);
        return 0;
    }
    for (int i = 1; i < p->nlv; i++) /* insertion sort, highest number first */
        for (int j = i; j > 0 && p->lv[j].n > p->lv[j - 1].n; j--) {
            level_spec_t x = p->lv[j];
            p->lv[j] = p->lv[j - 1];
            p->lv[j - 1] = x;
        }
    for (int i = 1; i < p->nlv; i++) {
        if (p->lv[i].n != p->lv[i - 1].n - 1) {
            fprintf(stderr, "%s: [%s] level %d follows %d: numbered with a gap\n", path, p->name, p->lv[i].n,
                    p->lv[i - 1].n);
            return 0;
        }
        if (p->lv[i].kbps > p->lv[i - 1].kbps) {
            fprintf(stderr, "%s: [%s] level %d has more bitrate than %d above it\n", path, p->name, p->lv[i].n,
                    p->lv[i - 1].n);
            return 0;
        }
    }
    p->max_kbps = p->lv[0].kbps;
    return 1;
}

/* reads the presets file: [settings] go to every preset that does not set them itself; a preset is its ladder rows
 * and the settings it sets. Returns how many presets it has, 0 if it is missing or has an error anywhere (the reason
 * on stderr). */
static int presets_read(const char *path, preset_t *out, int max)
{
    FILE *f = fopen(path, "r");
    if (!f) {
        fprintf(stderr, "%s: cannot read the presets\n", path);
        return 0;
    }
    static preset_t shared;
    memset(&shared, 0, sizeof(shared));
    preset_t *cur = &shared;
    int n = 0, ok = 1, ln = 0;
    char line[256];
    while (ok && fgets(line, sizeof(line), f)) {
        ln++;
        char *s = line + strspn(line, " \t"), *e = strchr(s, '#');
        if (e) *e = '\0';
        e = s + strlen(s);
        while (e > s && isspace((unsigned char)e[-1])) *--e = '\0';
        if (!*s)
            continue;
        if (*s == '[') {
            char name[32];
            if (sscanf(s, "[%31[^]]]", name) != 1 || (strcmp(name, "settings") && n == max)) {
                fprintf(stderr, "%s:%d: %s\n", path, ln, n == max ? "too many presets" : "bad section");
                ok = 0;
            } else if (!strcmp(name, "settings")) {
                cur = &shared;
            } else {
                memset(&out[n], 0, sizeof(out[n]));
                snprintf(out[n].name, sizeof(out[n].name), "%s", name);
                cur = &out[n++];
            }
        } else if (isdigit((unsigned char)*s) || ((*s == '-' || *s == '+') && isdigit((unsigned char)s[1]))) {
            if (cur == &shared || !level_row(cur, s)) {
                fprintf(stderr, "%s:%d: %s\n", path, ln, cur == &shared ? "a ladder row outside a preset"
                        : "bad ladder row (level kbit/s fps despike sharpness color)");
                ok = 0;
            }
        } else {
            char key[32];
            double v;
            int k = -1, got = sscanf(s, "%31[^= \t] %*[= \t]%lf", key, &v);
            if (got >= 1)
                for (k = NPKEYS - 1; k >= 0 && strcmp(PKEYS[k].key, key); k--);
            if (k < 0 || got != 2) {
                fprintf(stderr, "%s:%d: %s: %s\n", path, ln, k < 0 ? "unknown setting" : "bad value (key = number)", s);
                ok = 0;
            } else {
                *(double *)((char *)cur + PKEYS[k].off) = v;
                cur->set |= 1u << k;
            }
        }
    }
    fclose(f);
    if (ok && !n) {
        fprintf(stderr, "%s: no [preset]\n", path);
        ok = 0;
    }
    for (int i = 0; ok && i < n; i++) {
        for (int k = 0; k < NPKEYS; k++) /* what the preset does not set: from [settings] */
            if (!(out[i].set >> k & 1) && shared.set >> k & 1) {
                *(double *)((char *)&out[i] + PKEYS[k].off) = *(double *)((char *)&shared + PKEYS[k].off);
                out[i].set |= 1u << k;
            }
        ok = preset_check(&out[i], path);
    }
    return ok ? n : 0;
}

/* ---- config */
typedef struct {
    char ground_ip[128];
    char camera_host[128];
    char camera_port[8];
    char preset[32];
    char presets[128]; /* ALINK_PRESETS: the presets file */
    int enabled, control_port;
    int link_ladder;   /* ALINK_LINK_LADDER */
    int thermal;       /* ALINK_THERMAL */
    char temp_profile[128];
} conf_t;

/* the last occurrence of a key wins, as in Config::readConfig */
static void conf_read(conf_t *c)
{
    char camera[128] = "127.0.0.1:80", on[16];
    snprintf(c->preset, sizeof(c->preset), "performance-low");
    snprintf(c->presets, sizeof(c->presets), "/etc/alink_presets.conf");
    c->enabled = 1;
    c->control_port = 2226;
    c->link_ladder = 1;
    c->thermal = 1;
    snprintf(c->temp_profile, sizeof(c->temp_profile), "/etc/temp_profile.conf");
    FILE *f = fopen(MASINA_CONF, "r");
    if (f) {
        char buf[256];
        while (fgets(buf, sizeof(buf), f)) {
            sscanf(buf, "GROUND_IP=%127s", c->ground_ip);
            sscanf(buf, "ALINK_CAMERA=%127s", camera);
            sscanf(buf, "ALINK_PRESET=%31s", c->preset);
            sscanf(buf, "ALINK_PRESETS=%127s", c->presets);
            sscanf(buf, "ALINK_CONTROL_PORT=%d", &c->control_port);
            if (sscanf(buf, "ALINK_ENABLED=%15s", on) == 1 && truthy(on) >= 0)
                c->enabled = truthy(on);
            if (sscanf(buf, "ALINK_LINK_LADDER=%15s", on) == 1 && truthy(on) >= 0)
                c->link_ladder = truthy(on);
            if (sscanf(buf, "ALINK_THERMAL=%15s", on) == 1 && truthy(on) >= 0)
                c->thermal = truthy(on);
            sscanf(buf, "ALINK_TEMP_PROFILE=%127s", c->temp_profile);
            if (!strncmp(buf, "ALINK_MIN_BITRATE=", 18) || !strncmp(buf, "ALINK_MIN_FPS=", 14) ||
                !strncmp(buf, "ALINK_BUF_CLEAR=", 16))
                fprintf(stderr, "warning: %s: %.*s is in the presets file now (levels, buf_clear), ignored\n",
                        MASINA_CONF, (int)strcspn(buf, "="), buf);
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
typedef struct { long kbps; int fps; isp_t isp; } level_t; /* one level of the ladder: what the camera gets */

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
    int lv_n;             /* levels built (0: no preset or no camera yet) */
    long long presets_id[4]; /* the presets file as last read: inode, size, change and modify time (all -1: missing) */
    int presets_seen;     /* it was looked at once */
    int level;            /* the level now */
    int raised;           /* went up a level since the last congested line */
    int ceil, ceil_n;     /* the level the last congestion started at, the how-many-th time in a row (0: none) */
    double ceil_t, ceil_hold; /* its last congested line, and how long after it the levels from there up wait */
    int edge;             /* a network rule is close to firing (EDGE_GAP) */
    int cell;             /* serving cell: 0 not seen yet, 1 there (earfcn, pci), 2 lost */
    double earfcn, pci, grace_until;
    int link_ladder;      /* congestion at the floor goes on down the ladder (ALINK_LINK_LADDER, control port) */
    int fps_cap;          /* frame rate the ladder allows (fps_full when not on it) */
    isp_t isp;            /* the ISP values the level forces now (mask 0: the camera's own) */
    int isp_saved[ISP_N]; /* the camera's values before they were forced, to put back (-1 unknown) */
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
                        tm, a->enabled, a->p ? a->p->name : "NA", a->current, a->p ? a->p->max_kbps : 0, a->fps, a->fps_cap,
                        isp_stage(&a->isp), a->link_ladder);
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

static int full_pic(const alink_t *a, int k);
static int level_of(const alink_t *a, long kbps);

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
        if (a->lv_n && full_pic(a, a->level)) /* the bitrate level at or below it (a picture level stays) */
            a->level = level_of(a, b);
        report(a, "external", prev, NULL);
        return 1;
    }
    a->current = b;
    return 0;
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
    if (!a->isp.mask || t < a->isp_next)
        return;
    a->isp_next = t + ISP_EVERY;
    static char body[8192];
    if (http_get(c, "/api/v1/iq", body, sizeof(body)) != 200)
        return; /* camera not up yet: next time */
    for (int i = 0; i < ISP_N; i++) {
        int v = a->isp.v[i];
        if (!(a->isp.mask >> i & 1) || iq_value(body, ISP_KEYS[i]) == v)
            continue;
        char path[64], reply[256];
        snprintf(path, sizeof(path), "/api/v1/iq/set?%s=%d", ISP_KEYS[i], v);
        if (http_get(c, path, reply, sizeof(reply)) != 200)
            fprintf(stderr, "camera %s:%s did not accept %s=%d\n", c->camera_host, c->camera_port, ISP_KEYS[i], v);
    }
}

/* the ISP values a level forces: what becomes forced is read from the camera first, what is no longer forced is put
 * back (a setting the camera had on auto comes back as a fixed value until waybeam restarts). The caller reports. */
static void isp_set(alink_t *a, const conf_t *c, double t, const isp_t *want)
{
    static char body[8192];
    if (isp_eq(want, &a->isp))
        return;
    unsigned newly = want->mask & ~a->isp.mask;
    if (newly) {
        int got = http_get(c, "/api/v1/iq", body, sizeof(body)) == 200;
        for (int i = 0; i < ISP_N; i++)
            if (newly >> i & 1)
                a->isp_saved[i] = got ? iq_value(body, ISP_KEYS[i]) : -1;
    }
    for (int i = 0; i < ISP_N; i++) {
        if (!(a->isp.mask >> i & 1) || want->mask >> i & 1 || a->isp_saved[i] < 0)
            continue;
        char path[64], reply[256];
        snprintf(path, sizeof(path), "/api/v1/iq/set?%s=%d", ISP_KEYS[i], a->isp_saved[i]);
        http_get(c, path, reply, sizeof(reply));
    }
    a->isp = *want;
    a->isp_next = 0;
    isp_keep(a, c, t); /* at once */
}

/* ---- the ladder (see the top) */

static const level_t *lv(const alink_t *a, int k) { return &a->lv[k - a->lv_lo]; }

/* the full frame rate and picture: a bitrate level, not a picture level */
static int full_pic(const alink_t *a, int k) { return lv(a, k)->fps == a->fps_full && !lv(a, k)->isp.mask; }

/* the preset's levels for the camera's full frame rate; with link_ladder off they end above the first picture level.
 * a->level is clamped into them. */
static void ladder_build(alink_t *a)
{
    const preset_t *p = a->p;
    if (!p || a->fps_full <= 0)
        return;
    int n = 0;
    for (; n < p->nlv; n++) {
        const level_spec_t *s = &p->lv[n];
        int fps = s->fps <= 1 ? (int)(a->fps_full * s->fps + 0.5) : s->fps < a->fps_full ? (int)(s->fps + 0.5) : a->fps_full;
        if (fps < 1) fps = 1;
        if (n && !a->link_ladder && (fps < a->fps_full || s->isp.mask))
            break;
        a->lv[p->nlv - 1 - n] = (level_t){ s->kbps, fps, s->isp }; /* bottom first, moved down below */
    }
    if (n < p->nlv) /* left out the bottom ones */
        memmove(a->lv, a->lv + (p->nlv - n), n * sizeof(a->lv[0]));
    a->lv_n = n;
    a->lv_hi = p->lv[0].n;
    a->lv_lo = p->lv[0].n - n + 1;
    if (a->level > a->lv_hi) a->level = a->lv_hi;
    if (a->level < a->lv_lo) a->level = a->lv_lo;
}

/* the highest bitrate level (full picture) at or below kbps; the lowest bitrate level if all are above */
static int level_of(const alink_t *a, long kbps)
{
    int low = a->lv_hi;
    for (int k = a->lv_hi; k >= a->lv_lo; k--)
        if (full_pic(a, k)) {
            if (lv(a, k)->kbps <= kbps)
                return k;
            low = k;
        }
    return low;
}

static int eff_fps(const alink_t *a, int fps) { return a->therm_fps > 0 && a->therm_fps < fps ? a->therm_fps : fps; }

/* the next level up (dir 1) or down (-1) that changes something on the camera (a frame rate above the thermal cap
 * does not), the current one if there is none */
static int level_next(const alink_t *a, int dir)
{
    const level_t *cur = lv(a, a->level);
    for (int k = a->level + dir; k >= a->lv_lo && k <= a->lv_hi; k += dir) {
        const level_t *s = lv(a, k);
        if (s->kbps != cur->kbps || !isp_eq(&s->isp, &cur->isp) || eff_fps(a, s->fps) != eff_fps(a, cur->fps))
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
    int changed = k != a->level || s->kbps != a->current || !isp_eq(&s->isp, &a->isp) || s->fps != a->fps_cap;
    /* live: /api/v1/set makes waybeam save its whole config, a lowered frame rate with it (it stayed at 15) */
    if (s->kbps != a->current && !camera_set_live(c, "video0.bitrate", s->kbps)) {
        fprintf(stderr, "camera %s:%s did not accept bitrate %ld\n", c->camera_host, c->camera_port, s->kbps);
        return 0;
    }
    a->current = s->kbps;
    a->level = k;
    isp_set(a, c, t, &s->isp);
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
    ladder_build(a);
    if (a->lv_n)
        a->level = level_of(a, b);
    report(a, reason, b, NULL);
    if (a->enabled && a->lv_n)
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
    isp_set(a, c, now(), &(isp_t){ 0 });
    /* the frame rate goes back too, but not above the thermal cap while modem_alink keeps running */
    int back = strcmp(reason, "exit") && a->therm_fps > 0 && a->therm_fps < a->fps_full ? a->therm_fps : a->fps_full;
    if (a->fps != back && camera_set_live(c, "video0.fps", back))
        a->fps = back;
    report(a, reason, prev, NULL);
}

/* the network's view of the link from modem_link's trigger and serving cell: sets a->edge, a->cell, a->grace_until */
static void link_state(alink_t *a, const link_t *l, double t)
{
    /* entered at edge_gap, left 1 dB above it so a gap hovering at the threshold does not report on every line */
    int edge = l->has_trigger && strncmp(l->trigger, "A1", 2) && l->trigger_gap <= a->p->edge_gap + (a->edge ? 1 : 0);
    if (edge && !a->edge)
        report(a, "edge", a->current, l);
    a->edge = edge;
    if (l->has_cell) {
        if (a->cell == 2 || (a->cell == 1 && (l->earfcn != a->earfcn || l->pci != a->pci))) {
            a->grace_until = t + a->p->handover_grace;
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

/* a congestion after a level up (or the first one, or after hold_memory s without): remembers the level it started at.
 * At that level or lower, soon after the last one: the same again, the wait before trying it doubles. */
static void congestion_start(alink_t *a, double t)
{
    const preset_t *p = a->p;
    int again = a->ceil_n > 0 && t - a->ceil_t < p->hold_memory && a->level <= a->ceil;
    a->ceil_n = again ? a->ceil_n + 1 : 1;
    a->ceil = a->level;
    a->ceil_hold = p->hold;
    for (int i = 1; i < a->ceil_n && a->ceil_hold < p->hold_max; i++)
        a->ceil_hold *= 2;
    if (a->ceil_hold > p->hold_max)
        a->ceil_hold = p->hold_max;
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
    if (p->buf_clear > 0 && l->has_bmax && l->queue_max >= p->buf_clear)
        a->buf_high_t = t;
    if (t - a->buf_high_t < p->buf_quiet)
        clear = 0; /* the buffer peaked at buf_clear within buf_quiet s: nothing goes back up yet */
    if (a->current > p->max_kbps) {
        level_set(a, c, t, a->lv_hi, "max", l); /* someone else set more than the preset allows */
    } else if (congested) {
        a->clear_since = -1;
        if (!a->was_congested) { /* the queue the drain check starts from */
            a->change_queue = drain_kb;
            a->change_t = t;
            if (a->raised || !a->ceil_n || t - a->ceil_t >= p->hold_memory)
                congestion_start(a, t); /* not while it is still the same congestion (no level up since) */
            a->raised = 0;
        }
        a->ceil_t = t;
        /* nothing while the standing queue is on course to be gone within drain_wait s since the last change: the
         * queue decides, not the uplink rate (a high rate with a standing queue never read as too much) */
        double since = t - a->change_t, fell = a->change_queue - drain_kb;
        int draining = fell > 0 && since > 0 && drain_kb / (fell / since) <= p->drain_wait;
        int to = level_next(a, -1);
        if (to < a->level && lv(a, to)->kbps < a->current) {
            /* a bitrate step: straight on down the bitrate steps to the one the link carries (with a queue waiting
             * the modem sends all the link gives it), but not below cut_floor of the bitrate in one go */
            double aim = l->has_ul ? l->ul_rate * 1000 * p->ul_share - drain_kb * 8 / p->drain : 0; /* kbit/s */
            while (l->has_ul && to > a->lv_lo && lv(a, to)->kbps > aim && lv(a, to - 1)->kbps < lv(a, to)->kbps &&
                   lv(a, to - 1)->kbps >= a->current * p->cut_floor)
                to--;
            if (t - a->last_change < p->min_gap)
                to = a->level;
        } else if (t - a->last_change < p->ladder_gap)
            to = a->level; /* a picture level: one per ladder_gap */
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

/* reads the presets file at start and again when it changed: the preset of the same name goes on with the new values
 * (the file's first if that name is gone). A file with an error is not used, the previous presets stay. Without any
 * presets the bitrate is left alone (enable needs them); the first usable file starts it as masina.conf says. */
static void presets_reload(alink_t *a, const conf_t *c, const char *want)
{
    static char first[32]; /* the preset asked for at start (argv or ALINK_PRESET), until there are presets */
    if (!first[0])
        snprintf(first, sizeof(first), "%s", want);
    /* changed: another inode (replaced, renamed over), size or change time (any write; no copy tool keeps it) */
    struct stat st;
    long long id[4] = { -1, -1, -1, -1 };
    if (!stat(c->presets, &st)) {
        id[0] = (long long)st.st_ino;
        id[1] = (long long)st.st_size;
        id[2] = (long long)st.st_ctim.tv_sec * 1000000000LL + st.st_ctim.tv_nsec;
        id[3] = (long long)st.st_mtim.tv_sec * 1000000000LL + st.st_mtim.tv_nsec;
    }
    if (a->presets_seen && !memcmp(id, a->presets_id, sizeof(id)))
        return;
    a->presets_seen = 1;
    memcpy(a->presets_id, id, sizeof(id));
    static preset_t got[PRESETS_MAX];
    int n = presets_read(c->presets, got, PRESETS_MAX);
    if (!n) {
        report(a, a->p ? "presets_error" : "no_presets", a->current, NULL);
        return;
    }
    const preset_t *had = a->p;
    char name[32];
    snprintf(name, sizeof(name), "%s", had ? had->name : first);
    int bitrate_level = a->lv_n && full_pic(a, a->level);
    memcpy(presets, got, n * sizeof(presets[0]));
    npresets = n;
    if (!(a->p = preset_find(name))) {
        fprintf(stderr, "%s: no preset %s, using %s\n", c->presets, name, presets[0].name);
        a->p = &presets[0];
    }
    ladder_build(a);
    if (a->lv_n && bitrate_level)
        a->level = level_of(a, a->current);
    a->ceil_n = 0;
    if (!had) {
        a->enabled = c->enabled;
        if (a->enabled && a->current)
            camera_attach(a, c, "enable");
    } else {
        report(a, "presets", a->current, NULL);
        if (a->enabled && a->lv_n)
            level_set(a, c, now(), a->level, "presets", NULL);
    }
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
            } else if (on && !a->p) {
                ok = 0; /* no presets to run on */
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
                ladder_build(a); /* the picture levels come or go */
                if (a->enabled && a->lv_n && k < a->lv_lo)
                    level_set(a, c, now(), a->lv_lo, "link_ladder_off", NULL); /* was on a picture level */
                else
                    report(a, on ? "link_ladder_on" : "link_ladder_off", a->current, NULL);
            }
        } else if (!strcmp(tok, "preset")) {
            const preset_t *p = preset_find(v);
            if (!p) {
                ok = 0;
            } else if (p != a->p) {
                int bitrate_level = a->lv_n && full_pic(a, a->level);
                a->p = p;
                ladder_build(a); /* other levels: on a bitrate level, the one at or below the bitrate now */
                if (a->lv_n && bitrate_level)
                    a->level = level_of(a, a->current);
                a->ceil_n = 0;
                report(a, "preset", a->current, NULL);
                if (a->enabled && a->lv_n)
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
    a.link_ladder = c.link_ladder;
    udp_open(c.ground_ip);
    presets_reload(&a, &c, argc > 1 ? argv[1] : c.preset); /* enables it as masina.conf says if there are presets */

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
            presets_reload(&a, &c, c.preset); /* the file changed: its values from now on */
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
