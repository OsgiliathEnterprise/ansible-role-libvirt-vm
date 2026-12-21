"""Ansible filter plugin for non-destructive libvirt domain XML tuning."""

from __future__ import annotations

import xml.etree.ElementTree as ET
from typing import Any

LIBOSINFO_NS = "http://libosinfo.org/xmlns/libvirt/domain/1.0"
ET.register_namespace("libosinfo", LIBOSINFO_NS)


def _as_bool(value: Any) -> bool:
    if isinstance(value, bool):
        return value
    if isinstance(value, (int, float)):
        return bool(value)
    return str(value).strip().lower() in ("1", "true", "yes", "on")


def _strip_live_runtime_xml(root: ET.Element) -> None:
    """Strip transient live-domain attributes so defineXML stays idempotent."""
    root.attrib.pop("id", None)

    for res in list(root.findall("resource")):
        part = res.find("partition")
        is_mach = part is not None and (part.text or "") == "/machine"
        if len(res) == 1 and is_mach:
            root.remove(res)

    for seclabel in list(root.findall("seclabel")):
        if seclabel.get("type") == "dynamic":
            root.remove(seclabel)

    devices = root.find("devices")
    if devices is None:
        return

    for elem in devices.iter():
        for alias in list(elem.findall("alias")):
            if not alias.get("name", "").startswith("ua-"):
                elem.remove(alias)

    for disk in devices.findall("disk"):
        src = disk.find("source")
        if src is not None:
            src.attrib.pop("index", None)
        for bs in list(disk.findall("backingStore")):
            if len(bs) == 0 and not (bs.text or "").strip():
                disk.remove(bs)

    for iface in devices.findall("interface"):
        for target in list(iface.findall("target")):
            if target.get("dev", "").startswith("vnet"):
                iface.remove(target)

    for tag in ("serial", "console"):
        for pty in devices.findall(tag):
            if pty.get("type") == "pty":
                pty.attrib.pop("tty", None)
                for src in list(pty.findall("source")):
                    pty.remove(src)

    for chan in devices.findall("channel"):
        if chan.get("type") == "unix":
            for src in list(chan.findall("source")):
                is_sock = "/libvirt/qemu/channel/" in src.get("path", "")
                if src.get("mode") == "bind" and is_sock:
                    chan.remove(src)
            target = chan.find("target")
            if target is not None:
                target.attrib.pop("state", None)


def _upsert_top_element(
    root: ET.Element, tag: str, after_tags: tuple[str, ...]
) -> ET.Element:
    existing = root.find(tag)
    if existing is not None:
        return existing
    insert_idx = 0
    for idx, child in enumerate(list(root)):
        if child.tag in after_tags:
            insert_idx = idx + 1
    elem = ET.Element(tag)
    root.insert(insert_idx, elem)
    return elem


def reconcile_libvirt_vm_xml(
    existing_xml: str,
    vm: dict[str, Any],
    defaults: dict[str, Any] | None = None,
) -> str:
    """Update resource-sharing elements in an existing libvirt domain XML."""
    cfg = defaults or {}
    root = ET.fromstring(existing_xml)
    _strip_live_runtime_xml(root)

    engine = root.get("type") or str(cfg.get("engine", "kvm"))

    if vm.get("memory_mb") is not None:
        mem_kib = int(vm["memory_mb"]) * 1024
        mem_after = ("name", "uuid", "metadata")
        mem_el = _upsert_top_element(root, "memory", mem_after)
        mem_el.attrib.clear()
        mem_el.set("unit", "KiB")
        mem_el.text = str(mem_kib)

        cur_mb = vm.get("current_memory_mb", vm["memory_mb"])
        cur_el = _upsert_top_element(
            root, "currentMemory", ("name", "uuid", "metadata", "memory")
        )
        cur_el.attrib.clear()
        cur_el.set("unit", "KiB")
        cur_el.text = str(int(cur_mb) * 1024)
    elif vm.get("current_memory_mb") is not None:
        cur_el = _upsert_top_element(
            root, "currentMemory", ("name", "uuid", "metadata", "memory")
        )
        cur_el.attrib.clear()
        cur_el.set("unit", "KiB")
        cur_el.text = str(int(vm["current_memory_mb"]) * 1024)

    devices = root.find("devices")
    has_virtiofs = (
        devices is not None and devices.find("filesystem") is not None
    )
    mem_alloc = str(
        vm.get(
            "memory_allocation_mode",
            cfg.get("memory_allocation_mode", "ondemand"),
        )
    )
    mem_share = _as_bool(
        vm.get("memory_sharepages", cfg.get("memory_sharepages", True))
    )
    if not has_virtiofs:
        for mb_old in list(root.findall("memoryBacking")):
            root.remove(mb_old)
        if mem_alloc or not mem_share:
            mb_el = _upsert_top_element(
                root,
                "memoryBacking",
                ("name", "uuid", "metadata", "memory", "currentMemory"),
            )
            if mem_alloc:
                ET.SubElement(mb_el, "allocation", {"mode": mem_alloc})
            if not mem_share:
                ET.SubElement(mb_el, "nosharepages")

    vcpu_after = (
        "name",
        "uuid",
        "metadata",
        "memory",
        "currentMemory",
        "memoryBacking",
    )
    vcpu_el = _upsert_top_element(root, "vcpu", vcpu_after)
    vcpu_count = int(vm.get("vcpus") or (vcpu_el.text or "1").strip())
    vcpu_placement = str(
        vm.get("vcpu_placement", cfg.get("vcpu_placement", "static"))
    )
    vcpu_cpuset = str(vm.get("cpuset", cfg.get("cpuset", "")))
    vcpu_el.attrib.clear()
    vcpu_el.set("placement", vcpu_placement)
    if vcpu_cpuset:
        vcpu_el.set("cpuset", vcpu_cpuset)
    cur_vcpus = vm.get("current_vcpus")
    if cur_vcpus is not None and int(cur_vcpus) < vcpu_count:
        vcpu_el.set("current", str(int(cur_vcpus)))
    vcpu_el.text = str(vcpu_count)

    iothreads_count = int(vm.get("iothreads", cfg.get("iothreads", 1)))
    for iot_old in list(root.findall("iothreads")):
        root.remove(iot_old)
    if iothreads_count > 0:
        iot_el = _upsert_top_element(
            root, "iothreads", vcpu_after + ("vcpu",)
        )
        iot_el.text = str(iothreads_count)

    cpu_shares = vm.get("cpu_shares", cfg.get("cpu_shares", 512))
    cpu_period = vm.get("cpu_period", cfg.get("cpu_period", 0))
    cpu_quota = vm.get("cpu_quota", cfg.get("cpu_quota", 0))
    vcpu_sched = str(
        vm.get("vcpu_scheduler", cfg.get("vcpu_scheduler", "batch"))
    )
    emul_sched = str(
        vm.get("emulator_scheduler", cfg.get("emulator_scheduler", "batch"))
    )
    iot_sched = str(
        vm.get("iothread_scheduler", cfg.get("iothread_scheduler", "batch"))
    )

    for ct_old in list(root.findall("cputune")):
        root.remove(ct_old)

    has_shares = cpu_shares is not None and int(cpu_shares) > 0
    has_period = cpu_period is not None and int(cpu_period) > 0
    has_quota = cpu_quota is not None and int(cpu_quota) != 0
    has_vsched = engine == "kvm" and bool(vcpu_sched)
    has_esched = engine == "kvm" and bool(emul_sched)
    has_isched = engine == "kvm" and iothreads_count > 0 and bool(iot_sched)

    has_cputune = any(
        (has_shares, has_period, has_quota, has_vsched, has_esched, has_isched)
    )
    if has_cputune:
        ct_el = _upsert_top_element(
            root, "cputune", vcpu_after + ("vcpu", "iothreads")
        )
        if has_shares:
            ET.SubElement(ct_el, "shares").text = str(int(cpu_shares))
        if has_period:
            ET.SubElement(ct_el, "period").text = str(int(cpu_period))
        if has_quota:
            ET.SubElement(ct_el, "quota").text = str(int(cpu_quota))
        if has_esched:
            eattrs = {"scheduler": emul_sched}
            eprio = vm.get("emulator_scheduler_priority")
            if emul_sched in ("fifo", "rr") and eprio is not None:
                eattrs["priority"] = str(int(eprio))
            ET.SubElement(ct_el, "emulatorsched", eattrs)
        if has_vsched:
            vprio = vm.get("vcpu_scheduler_priority")
            for vidx in range(vcpu_count):
                vattrs = {"vcpus": str(vidx), "scheduler": vcpu_sched}
                if vcpu_sched in ("fifo", "rr") and vprio is not None:
                    vattrs["priority"] = str(int(vprio))
                ET.SubElement(ct_el, "vcpusched", vattrs)
        if has_isched:
            iprio = vm.get("iothread_scheduler_priority")
            for iidx in range(1, iothreads_count + 1):
                iattrs = {"iothreads": str(iidx), "scheduler": iot_sched}
                if iot_sched in ("fifo", "rr") and iprio is not None:
                    iattrs["priority"] = str(int(iprio))
                ET.SubElement(ct_el, "iothreadsched", iattrs)

    if devices is not None:
        vol_discard = str(vm.get("discard", cfg.get("discard", "unmap")))
        vol_zeroes = str(
            vm.get("detect_zeroes", cfg.get("detect_zeroes", "unmap"))
        )
        vol_cache = str(vm.get("cache", cfg.get("cache", "")))
        vol_io = str(vm.get("io", cfg.get("io", "")))
        migrate_virtio = _as_bool(vm.get("migrate_ide_to_virtio", False))

        for idx, disk in enumerate(devices.findall("disk")):
            if disk.get("device") != "disk":
                continue
            driver = disk.find("driver")
            target = disk.find("target")
            if driver is None:
                continue
            if (
                migrate_virtio
                and target is not None
                and target.get("bus") == "ide"
            ):
                letter = "abcdefghijklmnopqrstuvwxyz"[idx]
                target.attrib.clear()
                target.set("dev", f"vd{letter}")
                target.set("bus", "virtio")
                for addr in list(disk.findall("address")):
                    if addr.get("type") == "drive":
                        disk.remove(addr)
            target_dev = target.get("dev", "") if target is not None else ""
            if vol_discard:
                driver.set("discard", vol_discard)
            else:
                driver.attrib.pop("discard", None)
            allow_zeroes = vol_zeroes != "unmap" or vol_discard == "unmap"
            if vol_zeroes and allow_zeroes:
                driver.set("detect_zeroes", vol_zeroes)
            else:
                driver.attrib.pop("detect_zeroes", None)
            if vol_cache:
                driver.set("cache", vol_cache)
            if vol_io:
                driver.set("io", vol_io)
            if iothreads_count > 0 and target_dev.startswith("vd"):
                driver.set("iothread", "1")
            else:
                driver.attrib.pop("iothread", None)

        b_model = str(
            vm.get("memballoon_model", cfg.get("memballoon_model", "virtio"))
        )
        b_autodeflate = _as_bool(
            vm.get(
                "memballoon_autodeflate",
                cfg.get("memballoon_autodeflate", True),
            )
        )
        b_fpr = _as_bool(
            vm.get(
                "memballoon_free_page_reporting",
                cfg.get("memballoon_free_page_reporting", True),
            )
        )
        b_stats = int(
            vm.get(
                "memballoon_stats_period",
                cfg.get("memballoon_stats_period", 5),
            )
        )

        balloon = devices.find("memballoon")
        if balloon is None:
            balloon = ET.SubElement(devices, "memballoon")
        preserved_children = [
            c for c in list(balloon) if c.tag in ("address", "alias")
        ]
        balloon.attrib.clear()
        for child in list(balloon):
            balloon.remove(child)
        balloon.set("model", b_model)
        if b_model != "none":
            if b_autodeflate:
                balloon.set("autodeflate", "on")
            if b_fpr:
                balloon.set("freePageReporting", "on")
            if b_stats > 0:
                ET.SubElement(balloon, "stats", {"period": str(b_stats)})
        for child in preserved_children:
            balloon.append(child)

    ET.indent(root, space="  ")
    return ET.tostring(root, encoding="unicode")


class FilterModule:
    """Ansible Jinja2 filters for libvirt domain XML management."""

    def filters(self) -> dict[str, Any]:
        return {
            "reconcile_libvirt_vm_xml": reconcile_libvirt_vm_xml,
        }
