#!/bin/sh
# The Android jobs' emulator, on the self-hosted Mac (.android-mac in
# .gitlab-ci.yml): an arm64 AVD, kept with the SDK in the build
# directory's cache, on the console port ANDROID_SERIAL names.
#
#   android-emulator.sh start API   create the AVD and start it booting
#   android-emulator.sh wait        wait for the boot; print the device
#   android-emulator.sh stop        stop it
#
# The emulator's output goes to emulator.log, and its process ID to
# emulator.pid, in the current directory.
set -eu
serial="${ANDROID_SERIAL:?ANDROID_SERIAL names the emulator, emulator-PORT}"
port="${serial#emulator-}"

case "${1:-}" in
start)
	api="${2:?the API level}"
	"$(dirname "$0")/android-sdk.sh" "system-images/android-$api/google_apis/arm64-v8a"
	# avdmanager asks whether to make a custom hardware profile.
	{ echo no || true; } | avdmanager create avd -n "ci$api" -k "system-images;android-$api;google_apis;arm64-v8a" --force >/dev/null
	emulator -accel-check
	emulator -avd "ci$api" -port "$port" -no-window -no-audio -no-boot-anim -no-snapshot \
		-gpu swiftshader_indirect -memory 4096 -cores 4 >emulator.log 2>&1 &
	echo $! >emulator.pid
	;;
wait)
	start=$(date +%s)
	until [ "$(adb -s "$serial" shell getprop sys.boot_completed 2>/dev/null | tr -d '\r')" = 1 ]; do
		if ! kill -0 "$(cat emulator.pid)" 2>/dev/null; then
			echo "the emulator exited" >&2
			tail -40 emulator.log >&2
			exit 1
		fi
		if [ $(($(date +%s) - start)) -ge 600 ]; then
			echo "the emulator didn't boot in 10 minutes" >&2
			tail -40 emulator.log >&2
			exit 1
		fi
		sleep 5
	done
	# Instrumented tests don't wait for animations. Just after the boot,
	# adb can lose its connection and exit 255 without a word: try again.
	for s in window_animation_scale transition_animation_scale animator_duration_scale; do
		tries=1
		until adb -s "$serial" shell settings put global "$s" 0; do
			if [ "$tries" -ge 10 ]; then
				echo "couldn't set $s in $tries tries" >&2
				tail -40 emulator.log >&2
				exit 1
			fi
			echo "setting $s failed: trying again" >&2
			tries=$((tries + 1))
			sleep 2
		done
	done
	echo "$serial booted in $(($(date +%s) - start))s: API $(adb -s "$serial" shell getprop ro.build.version.sdk | tr -d '\r'), $(adb -s "$serial" shell getprop ro.product.cpu.abi | tr -d '\r')"
	;;
stop)
	adb -s "$serial" emu kill >/dev/null 2>&1 || true
	if [ -f emulator.pid ]; then
		pid=$(cat emulator.pid)
		for _ in 1 2 3 4 5 6 7 8 9 10; do
			kill -0 "$pid" 2>/dev/null || break
			sleep 1
		done
		kill "$pid" 2>/dev/null || true
		rm -f emulator.pid
	fi
	;;
*)
	echo "usage: android-emulator.sh start API | wait | stop" >&2
	exit 2
	;;
esac
