#!/bin/sh
# mdev hook: usb0 appeared. At boot S40network brings it up (ifup usb0); this
# handles the modem coming back after the kernel's ehci_monitor has reset a
# wedged USB controller: DHCP again, and modem_link on the new serial ports.
# Installed with the mdev.conf rule:  usb0 root:root 660 @/lib/mdev/usb0-recover.sh

[ "$ACTION" = add ] || exit 0
# First appearance at boot: not configured yet, S40network will do it.
grep -q '^usb0=' /var/run/ifstate 2>/dev/null || exit 0

restart_modem_link() {
	P=/var/run/modem_link.pid
	[ -f $P ] || return 0
	# modem_link ignores SIGTERM and spins on the dead ttys: KILL it.
	start-stop-daemon -K -q -s KILL -p $P
	usleep 200000	# let it die, or -S below sees it still running
	# The old ttys were still open, so the new ones may have other numbers:
	# find the DIAG (interface 2) and AT (interface 4) ports of the modem,
	# which can appear a moment after usb0.
	i=0
	while [ $i -lt 10 ]; do
		d=$(ls /sys/bus/usb/devices/1-1:1.2 2>/dev/null | grep -m1 ttyUSB)
		a=$(ls /sys/bus/usb/devices/1-1:1.4 2>/dev/null | grep -m1 ttyUSB)
		[ -n "$d" ] && [ -n "$a" ] && break
		usleep 300000
		i=$((i + 1))
	done
	[ -n "$d" ] && [ -n "$a" ] || return 0
	start-stop-daemon -b -m -S -q -p $P -x modem_link -- 0.25 /dev/$d /dev/$a
	sleep 1
	if kill -0 "$(cat $P)" 2>/dev/null; then
		logger -t usb0-recover "modem_link restarted on /dev/$d /dev/$a"
	else
		logger -t usb0-recover "modem_link failed to start on /dev/$d /dev/$a"
	fi
}

L=/var/run/usb0-recover.lock
(
	# One instance at a time. If the modem enumerates again while we run
	# (a new usb0 with another ifindex), the running instance redoes it.
	mkdir $L 2>/dev/null || exit 0
	trap 'rmdir $L' EXIT
	n=0
	while [ $n -lt 3 ]; do
		idx=$(cat /sys/class/net/usb0/ifindex 2>/dev/null) || break
		logger -t usb0-recover "usb0 is back after a USB reset: DHCP and modem_link"
		# ifup returns only after the DHCP script's ntpd -q (up to 10 s),
		# long after the address and route are set: restart modem_link
		# alongside it, not after it.
		restart_modem_link &
		ifdown -f usb0
		ifup usb0
		wait
		[ "$(cat /sys/class/net/usb0/ifindex 2>/dev/null)" = "$idx" ] && break
		n=$((n + 1))
	done
) </dev/null >/dev/null 2>&1 &
