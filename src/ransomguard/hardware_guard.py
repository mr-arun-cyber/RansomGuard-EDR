"""
RansomGuard Hardware & Peripheral Sentinel.

Defends against:
  - BadUSB / USB Rubber Ducky keystroke injection attacks
  - Unauthorized USB mass storage and data exfiltration
  - Execution of untrusted binaries from removable drives (/media, /mnt)
  - HID keyboard spoofing while existing session is active

Techniques:
  - Linux sysfs (/sys/bus/usb/devices) & netlink/pyudev event listening
  - HID Class (03:00) detection and dual-keyboard anomaly alerts
  - Removable drive mount inspection (/proc/mounts noexec enforcement)
  - Hardware authorization control via sysfs 'authorized' toggle
"""

import os
import re
import time
import glob
import logging
import threading
from typing import Dict, List, Optional, Set, Any
from dataclasses import dataclass, field

logger = logging.getLogger("ransomguard.hardware_guard")

# USB Interface Classes
USB_CLASS_AUDIO = "01"
USB_CLASS_CDC = "02"
USB_CLASS_HID = "03"        # Human Interface Device (Keyboards, Mice, Ducky)
USB_CLASS_PHYSICAL = "05"
USB_CLASS_IMAGE = "06"
USB_CLASS_PRINTER = "07"
USB_CLASS_MASS_STORAGE = "08" # Flash drives
USB_CLASS_HUB = "09"
USB_CLASS_WIRELESS = "e0"

# Common BadUSB / Rubber Ducky known VID:PID or identifiers
KNOWN_ATTACK_HARDWARE = {
    "1fc9:0001": "USB Rubber Ducky (NXP)",
    "0483:df11": "Ducky / STM32 DFU Mode",
    "2341:8036": "Arduino Leonardo (BadUSB firmware candidate)",
    "2341:8037": "Arduino Micro (BadUSB firmware candidate)",
    "16c0:0486": "Teensyduino (BadUSB candidate)",
    "046d:c52b": "Logitech Unifying (Inspect for Bastille/MouseJack)",
}


@dataclass
class USBDevice:
    syspath: str
    bus_num: str
    dev_num: str
    vendor_id: str
    product_id: str
    manufacturer: str = "Unknown"
    product_name: str = "Unknown"
    serial: str = "Unknown"
    classes: List[str] = field(default_factory=list)
    is_hid: bool = False
    is_keyboard: bool = False
    is_storage: bool = False
    is_authorized: bool = True
    speed: str = "Unknown"
    first_seen: float = field(default_factory=time.time)

    @property
    def hwid(self) -> str:
        return f"{self.vendor_id}:{self.product_id}"


class HardwareSentinel:
    """
    Monitors peripheral plug/unplug events, detects BadUSB/Rubber Ducky devices,
    and inspects removable media mount security.
    """

    def __init__(self, check_interval: float = 2.5, auto_block_new_hid: bool = False):
        self.check_interval = check_interval
        self.auto_block_new_hid = auto_block_new_hid
        self._running = False
        self._thread: Optional[threading.Thread] = None
        self._lock = threading.Lock()

        # Device registry: syspath -> USBDevice
        self.devices: Dict[str, USBDevice] = {}
        self.alerts: List[Dict[str, Any]] = []

        # Baseline: initial set of devices present on boot/launch
        self._initial_keyboards_count = 0
        self._initialized = False

    def start(self):
        with self._lock:
            if self._running:
                return
            self._running = True

        # Perform initial baseline scan
        self._scan_and_sync(is_baseline=True)

        self._thread = threading.Thread(target=self._monitor_loop, daemon=True, name="HardwareSentinel")
        self._thread.start()
        logger.info("HardwareSentinel started (baseline devices: %d)", len(self.devices))

    def stop(self):
        with self._lock:
            self._running = False
        if self._thread and self._thread.is_alive():
            self._thread.join(timeout=2.0)
        logger.info("HardwareSentinel stopped")

    def get_devices(self) -> List[Dict[str, Any]]:
        with self._lock:
            return [
                {
                    "syspath": d.syspath,
                    "hwid": d.hwid,
                    "manufacturer": d.manufacturer,
                    "product": d.product_name,
                    "serial": d.serial,
                    "is_hid": d.is_hid,
                    "is_keyboard": d.is_keyboard,
                    "is_storage": d.is_storage,
                    "is_authorized": d.is_authorized,
                    "first_seen": d.first_seen,
                }
                for d in self.devices.values()
            ]

    def get_alerts(self, pop: bool = True) -> List[Dict[str, Any]]:
        with self._lock:
            if pop:
                res = list(self.alerts)
                self.alerts.clear()
                return res
            return list(self.alerts)

    def scan_usb_devices(self) -> Dict[str, USBDevice]:
        """Scan /sys/bus/usb/devices to build a dictionary of active devices."""
        found: Dict[str, USBDevice] = {}
        base_path = "/sys/bus/usb/devices"
        if not os.path.isdir(base_path):
            return found

        for entry in os.listdir(base_path):
            # Target usb device folders like '1-1', '2-2', ignore interface folders like '1-1:1.0'
            if ":" in entry:
                continue

            dev_dir = os.path.join(base_path, entry)
            id_vendor_file = os.path.join(dev_dir, "idVendor")
            id_product_file = os.path.join(dev_dir, "idProduct")

            if not os.path.isfile(id_vendor_file) or not os.path.isfile(id_product_file):
                continue

            try:
                vid = self._read_sysfs(id_vendor_file).lower()
                pid = self._read_sysfs(id_product_file).lower()
                mfr = self._read_sysfs(os.path.join(dev_dir, "manufacturer")) or "Generic"
                prod = self._read_sysfs(os.path.join(dev_dir, "product")) or "USB Device"
                serial = self._read_sysfs(os.path.join(dev_dir, "serial")) or "None"
                bus = self._read_sysfs(os.path.join(dev_dir, "busnum")) or "?"
                devnum = self._read_sysfs(os.path.join(dev_dir, "devnum")) or "?"
                speed = self._read_sysfs(os.path.join(dev_dir, "speed")) or "?"

                # Check authorization state
                auth_file = os.path.join(dev_dir, "authorized")
                is_authorized = True
                if os.path.isfile(auth_file):
                    val = self._read_sysfs(auth_file)
                    is_authorized = (val == "1")

                # Detect classes by scanning child interface folders ('1-1:1.0', etc.)
                classes: List[str] = []
                is_hid = False
                is_keyboard = False
                is_storage = False

                for iface in glob.glob(f"{dev_dir}/*:*"):
                    cls_file = os.path.join(iface, "bInterfaceClass")
                    proto_file = os.path.join(iface, "bInterfaceProtocol")
                    if os.path.isfile(cls_file):
                        c_val = self._read_sysfs(cls_file)
                        classes.append(c_val)
                        if c_val == USB_CLASS_HID:
                            is_hid = True
                            p_val = self._read_sysfs(proto_file)
                            # Protocol 01 in HID indicates Keyboard
                            if p_val == "01":
                                is_keyboard = True
                        elif c_val == USB_CLASS_MASS_STORAGE:
                            is_storage = True

                device = USBDevice(
                    syspath=dev_dir,
                    bus_num=bus,
                    dev_num=devnum,
                    vendor_id=vid,
                    product_id=pid,
                    manufacturer=mfr,
                    product_name=prod,
                    serial=serial,
                    classes=classes,
                    is_hid=is_hid,
                    is_keyboard=is_keyboard,
                    is_storage=is_storage,
                    is_authorized=is_authorized,
                    speed=speed,
                )
                found[dev_dir] = device

            except Exception as e:
                logger.debug("Error reading USB device at %s: %s", dev_dir, e)

        return found

    def check_mount_security(self) -> List[Dict[str, Any]]:
        """Inspect mounted storage volumes for insecure execution flags (missing noexec)."""
        issues = []
        try:
            with open("/proc/mounts", "r") as f:
                for line in f:
                    parts = line.split()
                    if len(parts) >= 4:
                        device_node, mount_point, fstype, options = parts[0], parts[1], parts[2], parts[3]
                        opts = options.split(",")

                        # Check removable media directories
                        if mount_point.startswith(("/media/", "/run/media/", "/mnt/")) and mount_point != "/mnt":
                            if "noexec" not in opts:
                                issues.append({
                                    "device": device_node,
                                    "mount": mount_point,
                                    "fstype": fstype,
                                    "issue": "Removable drive mounted without 'noexec'. Binaries can be executed directly!",
                                    "severity": "HIGH",
                                })
        except Exception as e:
            logger.debug("Failed to inspect /proc/mounts: %s", e)
        return issues

    def set_device_authorization(self, syspath: str, authorize: bool) -> bool:
        """Authorize or de-authorize a USB device using Linux sysfs."""
        auth_file = os.path.join(syspath, "authorized")
        if not os.path.isfile(auth_file):
            return False
        try:
            val = "1" if authorize else "0"
            with open(auth_file, "w") as f:
                f.write(val)
            logger.info("Device %s authorization set to %s", syspath, val)
            return True
        except PermissionError:
            logger.warning("Root permission required to toggle USB authorization for %s", syspath)
            return False
        except Exception as e:
            logger.error("Error setting authorization on %s: %s", syspath, e)
            return False

    def _scan_and_sync(self, is_baseline: bool = False):
        current = self.scan_usb_devices()

        with self._lock:
            # Check for newly plugged devices
            for path, dev in current.items():
                if path not in self.devices:
                    if not is_baseline:
                        self._handle_new_device(dev)
                    self.devices[path] = dev

            # Check for unplugged devices
            removed = [p for p in self.devices if p not in current]
            for p in removed:
                old_dev = self.devices.pop(p)
                if not is_baseline:
                    logger.info("USB device unplugged: %s (%s)", old_dev.product_name, old_dev.hwid)

            if is_baseline:
                self._initial_keyboards_count = sum(1 for d in self.devices.values() if d.is_keyboard)
                self._initialized = True

    def _handle_new_device(self, dev: USBDevice):
        """Analyze a newly plugged device for BadUSB / Rubber Ducky behavior."""
        logger.info("New USB device detected: %s [%s] (%s)", dev.product_name, dev.hwid, dev.manufacturer)

        # 1. Signature Check against known malicious microcontroller profiles
        if dev.hwid in KNOWN_ATTACK_HARDWARE:
            label = KNOWN_ATTACK_HARDWARE[dev.hwid]
            alert = {
                "timestamp": time.time(),
                "severity": "CRITICAL",
                "title": f"MALICIOUS HARDWARE SIGNATURE: {label}",
                "description": f"Plugged device matches signature for {label} ({dev.hwid}). Potential keystroke injection tool!",
                "hwid": dev.hwid,
                "device": dev.product_name,
                "path": dev.syspath,
            }
            self.alerts.append(alert)
            logger.warning("CRITICAL: Malicious hardware signature: %s", label)

        # 2. Dual-Keyboard / Injected HID Anomaly (Rubber Ducky Pattern)
        # If an interactive desktop session is already running and a *second* keyboard suddenly attaches:
        if dev.is_keyboard:
            existing_kb_count = sum(1 for d in self.devices.values() if d.is_keyboard)
            if existing_kb_count >= 1 or self._initial_keyboards_count >= 1:
                alert = {
                    "timestamp": time.time(),
                    "severity": "WARNING",
                    "title": "SECONDARY USB KEYBOARD DETECTED (Rubber Ducky Risk)",
                    "description": (
                        f"Device '{dev.product_name}' registered as a Human Interface Device (Keyboard). "
                        "An active keyboard is already present. Inspect immediately to verify physical origin."
                    ),
                    "hwid": dev.hwid,
                    "device": dev.product_name,
                    "path": dev.syspath,
                }
                self.alerts.append(alert)
                logger.warning("ALERT: Secondary keyboard attached: %s (%s)", dev.product_name, dev.hwid)

                # Optional automatic lockdown
                if self.auto_block_new_hid:
                    blocked = self.set_device_authorization(dev.syspath, False)
                    if blocked:
                        dev.is_authorized = False
                        logger.info("Auto-blocked new keyboard device: %s", dev.syspath)

        # 3. Mass storage warning
        if dev.is_storage:
            alert = {
                "timestamp": time.time(),
                "severity": "INFO",
                "title": "USB MASS STORAGE INSERTED",
                "description": f"Flash storage device mounted: '{dev.product_name}' by '{dev.manufacturer}'.",
                "hwid": dev.hwid,
                "device": dev.product_name,
                "path": dev.syspath,
            }
            self.alerts.append(alert)

    def _monitor_loop(self):
        while self._running:
            try:
                self._scan_and_sync(is_baseline=False)
            except Exception as e:
                logger.error("Error in HardwareSentinel monitor loop: %s", e)
            time.sleep(self.check_interval)

    @staticmethod
    def _read_sysfs(filepath: str) -> str:
        try:
            with open(filepath, "r", encoding="utf-8", errors="ignore") as f:
                return f.read().strip()
        except:
            return ""
