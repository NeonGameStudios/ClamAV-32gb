"""Experimental host-side update lease shared with the diagnostic scanner.

The caller is a trusted supervisor. This is not a production coordinator:
unmanaged scanners/updaters are not excluded, database generations and
certificates are not bound, and crash recovery is deliberately manual.
The process owns the lock until it exits; uncertain cleanup retains a marker.
"""
import json
import os
from pathlib import Path
import stat
import subprocess
import time

from largefile_ram_scan_lease import LeasePins, ScanLease


class UpdateLeaseError(RuntimeError):
    pass


class UpdateLease:
    def __init__(self, lease_directory, parent_cgroup):
        if os.geteuid() != 0:
            raise UpdateLeaseError('trusted root supervisor required')
        self.directory = Path(lease_directory)
        self.parent = Path(parent_cgroup)
        self.directory_fd = os.open(self.directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        self.held = None
        self.marker_identity = None
        self.marker_bytes = None
        self.finished = False
        self.child = None
        try:
            directory = os.fstat(self.directory_fd)
            lock = os.stat('scan.lock', dir_fd=self.directory_fd, follow_symlinks=False)
            namespace = os.stat('/proc/self/ns/mnt')
            self.held = ScanLease.acquire(self.directory_fd, 'scan.lock', LeasePins(
                directory.st_dev, directory.st_ino, lock.st_dev, lock.st_ino,
                namespace.st_dev, namespace.st_ino, 0))
            parent = self.parent.stat()
            if (not stat.S_ISDIR(parent.st_mode) or
                    (str(self.parent) != '/sys/fs/cgroup' and not str(self.parent).startswith('/sys/fs/cgroup/'))):
                raise UpdateLeaseError('invalid parent cgroup')
            self.parent_identity = (parent.st_dev, parent.st_ino)
            ticks = int(Path('/proc/self/stat').read_text().rsplit(')', 1)[1].split()[19])
            marker = {'schema':'clamav-ram-update-marker-v1', 'operation':'database-update',
                      'boot_id':Path('/proc/sys/kernel/random/boot_id').read_text().strip(),
                      'supervisor_pid':os.getpid(), 'supervisor_start_ticks':ticks,
                      'parent_cgroup':str(self.parent), 'parent_device':parent.st_dev,
                      'parent_inode':parent.st_ino, 'created_ns':time.time_ns()}
            self.marker_bytes = (json.dumps(marker, sort_keys=True)+'\n').encode()
            fd = os.open('active.json', os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                         0o600, dir_fd=self.directory_fd)
            try:
                current = os.fstat(fd)
                self.marker_identity = (current.st_dev, current.st_ino)
                if os.write(fd, self.marker_bytes) != len(self.marker_bytes):
                    raise UpdateLeaseError('short marker write')
                os.fsync(fd)
            finally:
                os.close(fd)
            os.fsync(self.directory_fd)
            self.held.validate_identity()
        except BaseException:
            # If the marker was created it intentionally stays dirty. The
            # caller must terminate the owning process so the lock can close.
            os.close(self.directory_fd)
            raise

    def assert_identity(self):
        if self.finished or self.held is None or self.marker_identity is None:
            raise UpdateLeaseError('update lease unavailable')
        self.held.validate_identity()
        current = os.stat('active.json', dir_fd=self.directory_fd, follow_symlinks=False)
        if (not stat.S_ISREG(current.st_mode) or current.st_uid != 0 or current.st_nlink != 1 or
                current.st_mode & 0o077 or (current.st_dev, current.st_ino) != self.marker_identity):
            raise UpdateLeaseError('update marker identity changed')
        fd = os.open('active.json', os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC, dir_fd=self.directory_fd)
        try:
            if ((os.fstat(fd).st_dev, os.fstat(fd).st_ino) != self.marker_identity or
                    os.read(fd, len(self.marker_bytes)+1) != self.marker_bytes):
                raise UpdateLeaseError('update marker content changed')
        finally:
            os.close(fd)
        parent = self.parent.stat()
        if (parent.st_dev, parent.st_ino) != self.parent_identity:
            raise UpdateLeaseError('update parent cgroup identity changed')

    def bind_child(self, *, container_id, host_pid):
        """Pin the updater's cgroup and process before its start gate opens."""
        if (self.child is not None or not isinstance(container_id, str) or len(container_id) != 64 or
                any(c not in '0123456789abcdef' for c in container_id) or
                type(host_pid) is not int or host_pid <= 1):
            raise UpdateLeaseError('invalid updater child identity')
        self.assert_identity()
        child = self.parent/('docker-'+container_id+'.scope')
        current = child.stat()
        if str(host_pid) not in (child/'cgroup.procs').read_text().split():
            raise UpdateLeaseError('updater is outside pinned cgroup')
        proc = Path('/proc')/str(host_pid)
        expected = '0::'+str(child).removeprefix('/sys/fs/cgroup')
        if (proc/'cgroup').read_text().strip() != expected:
            raise UpdateLeaseError('updater process cgroup differs')
        ticks = int((proc/'stat').read_text().rsplit(')', 1)[1].split()[19])
        self.child = {'container':container_id, 'pid':host_pid, 'start_ticks':ticks,
                      'identity':(current.st_dev,current.st_ino)}
        return dict(self.child)

    def finish_success(self, *, container_id):
        """Clear only after the exact successful container is stopped and empty.

        The supervisor must separately establish a successful updater and
        watchdog outcome. This method never finalizes a failed or unknown run.
        """
        if (not isinstance(container_id, str) or len(container_id) != 64 or
                any(c not in '0123456789abcdef' for c in container_id) or
                self.child is None or self.child['container'] != container_id):
            raise UpdateLeaseError('invalid updater container identity')
        self.assert_identity()
        inspection = json.loads(subprocess.run(['docker','inspect',container_id], capture_output=True,
                                                check=True, timeout=10).stdout)
        if len(inspection) != 1 or inspection[0]['Id'] != container_id:
            raise UpdateLeaseError('updater container identity changed')
        entry = inspection[0]; config = entry['HostConfig']
        if (entry['State']['Running'] or entry['State']['Pid'] != 0 or entry['State']['ExitCode'] != 0 or
                entry['Config']['User'] != '1000:1000' or config['Privileged'] is not False or
                config['ReadonlyRootfs'] is not True or config['CapDrop'] != ['ALL'] or
                config['CgroupnsMode'] != 'private' or
                not any('no-new-privileges' in item for item in config['SecurityOpt'])):
            raise UpdateLeaseError('updater stopped state or confinement invalid')
        child = self.parent/('docker-'+container_id+'.scope')
        try:
            current = child.stat()
        except FileNotFoundError:
            current = None
        if current is not None and ((current.st_dev, current.st_ino) != self.child['identity'] or
                                    'populated 0' not in (child/'cgroup.events').read_text().splitlines()):
            raise UpdateLeaseError('updater cgroup changed or remains populated')
        proc_stat = Path('/proc')/str(self.child['pid'])/'stat'
        try:
            ticks = int(proc_stat.read_text().rsplit(')', 1)[1].split()[19])
        except FileNotFoundError:
            ticks = None
        if ticks == self.child['start_ticks']:
            raise UpdateLeaseError('updater process generation remains alive')
        self.assert_identity()
        os.unlink('active.json', dir_fd=self.directory_fd)
        os.fsync(self.directory_fd)
        self.finished = True
        return {'marker_removed':True, 'container':container_id,
                'scope':'experimental cooperating update; not production qualification'}
