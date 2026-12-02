import copy,hashlib,json,os,struct,tempfile,unittest
from pathlib import Path
from unittest.mock import patch
import largefile_ram_allocation_domain as domain
import largefile_ram_raw_scan as runner
import largefile_ram_raw_scan_test as baseline_tests

class NativeDomainRecordTests(unittest.TestCase):
    def fixture(self):
        p={"pid":1,"start_ticks":12345,"uid":1000,"gid":1000,"cgroup":{"identity":[31,456]},
           "user_namespace":[4,4026531837],"cgroup_namespace":[4,123],"pid_namespace":[4,124],
           "controls":{"memory.max":str(55<<30),"memory.swap.max":"0"},
           "boot_id":"01234567-89ab-cdef-0123-456789abcdef"}
        request={"schema":domain.SCHEMA,"nonce":"a"*64,"source":{"bytes":4097,"sha256":"b"*64},
                 "producer":p,"input_created":False}
        ack={"schema":domain.SCHEMA,"request":request,"host":{"container_id":"c"*64,"init_host_pid":987,
             "input_shmem_bytes":0,"controls_protected":True,"trust_scope":"trusted host kernel/runtime preserves controls"}}
        raw=(json.dumps(ack,sort_keys=True)+"\n").encode()
        digest=hashlib.sha256(raw).hexdigest()
        return ack,raw,digest,domain.make_native_record(ack,100,digest)
    def object(self,root,ack,digest):
        obj=domain.AllocationDomain.__new__(domain.AllocationDomain)
        obj.control=root;obj.native_fd=None;obj.request=ack["request"];obj.before=ack["request"]["producer"]
        obj.ack_sha256=digest;obj.memory_cap=55<<30;obj.receipt={"admission_time_ns":200}
        return obj
    def test_fixed_record_layout_and_padding(self):
        ack,raw,digest,data=self.fixture()
        self.assertEqual(len(data),320);self.assertEqual(data[:8],b"CLARMD01")
        fields=struct.unpack_from("<18Q",data,8)
        self.assertEqual(fields[0:6],(1,12345,1000,1000,31,456))
        self.assertEqual(fields[12:],(55<<30,0,0,4097,987,100))
        self.assertEqual(data[152:184],bytes.fromhex("a"*64))
        self.assertEqual(data[184:216],bytes.fromhex("b"*64))
        self.assertEqual(data[216:248],bytes.fromhex(digest))
        self.assertEqual(data[248:280],bytes.fromhex("c"*64))
        self.assertEqual(data[296:],bytes(24))
    def test_negative_overflow_boolean_scalars_refused(self):
        ack,raw,digest,data=self.fixture()
        for value in [-1,1<<64,True,1.5]:
            altered=copy.deepcopy(ack);altered["request"]["source"]["bytes"]=value
            with self.subTest(value=value),self.assertRaises(RuntimeError):domain.make_native_record(altered,100,digest)
    def test_noncanonical_digests_refused(self):
        ack,raw,digest,data=self.fixture()
        for value in ["0"*63,"G"*64,"B"*64,None]:
            with self.subTest(value=value),self.assertRaises(RuntimeError):domain.make_native_record(ack,100,value)
    def test_native_descriptor_matches_host_ack_and_closes(self):
        ack,raw,digest,data=self.fixture()
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp);p=root/"native.bin";p.write_bytes(data);p.chmod(0o444)
            obj=self.object(root,ack,digest)
            with patch.object(obj,"check"),patch.object(obj,"read_ack",return_value=(ack,raw,p.stat())):
                fd=obj.open_native()
                self.assertEqual(obj.receipt["native_record"]["domain_record_sha256"],hashlib.sha256(data).hexdigest())
                self.assertIn(str(fd),obj.native_options()[0])
                obj.close_native()
                with self.assertRaises(OSError):os.fstat(fd)
    def test_changed_padding_nonce_and_future_timestamp_refused_with_owned_slot(self):
        ack,raw,digest,data=self.fixture()
        bad=[]
        for offset in [152,296]:
            altered=bytearray(data);altered[offset]^=1;bad.append(bytes(altered))
        bad.append(domain.make_native_record(ack,201,digest))
        for data in bad:
            with tempfile.TemporaryDirectory() as tmp:
                root=Path(tmp);p=root/"native.bin";p.write_bytes(data);p.chmod(0o444)
                obj=self.object(root,ack,digest)
                with patch.object(obj,"check"),patch.object(obj,"read_ack",return_value=(ack,raw,p.stat())):
                    with self.assertRaises(RuntimeError):obj.open_native()
                    self.assertIsNotNone(obj.native_fd)
                    self.assertNotIn("native_record",obj.receipt)
                    obj.close_native()
    def test_close_error_never_retries_numeric_descriptor(self):
        with tempfile.TemporaryFile() as tmp:
            obj=domain.AllocationDomain.__new__(domain.AllocationDomain);obj.native_fd=tmp.fileno()
            with patch.object(domain.os,"close",side_effect=OSError("uncertain")) as close:
                with self.assertRaises(OSError):obj.close_native()
                obj.close_native()
                self.assertEqual(close.call_count,1)
                self.assertIsNone(obj.native_fd)
    def test_terminal_domain_required_at_both_native_boundaries(self):
        expected={"domain_required":1,"domain_checked":1,"domain_cgroup_inode":456,
                  "domain_nonce":"a"*64,"domain_record_sha256":"b"*64}
        factory=baseline_tests.NativeTerminalReceiptTests()
        for phase in ["before_teardown_verification","after_teardown_verification"]:
            for key in expected:
                report,admitted,scanner=factory.fixture()
                for p in ["before_teardown_verification","after_teardown_verification"]:
                    report["ram_terminal_residency"][p].update(expected)
                runner.validate_terminal_residency(report,admitted,scanner,domain={"native_record":expected})
                report["ram_terminal_residency"][phase].pop(key)
                with self.assertRaisesRegex(RuntimeError,"allocation-domain"):
                    runner.validate_terminal_residency(report,admitted,scanner,domain={"native_record":expected})

if __name__=="__main__":unittest.main()
