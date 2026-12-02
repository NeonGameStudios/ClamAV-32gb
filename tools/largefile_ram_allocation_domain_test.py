import copy,json,os,tempfile,unittest
from pathlib import Path
from types import SimpleNamespace
from unittest.mock import patch
import largefile_ram_allocation_domain as domain


class DomainMemoryChargeTests(unittest.TestCase):
    def setUp(self):
        self.obj=domain.AllocationDomain.__new__(domain.AllocationDomain)
        self.obj.memory_cap=1000
        self.info=SimpleNamespace(st_uid=0,st_mode=0o444)

    def observe(self,current,events,info=None):
        with patch.object(self.obj,'check') as check, patch.object(domain,'read_bounded',
                side_effect=[(current,info or self.info),(events,self.info)]):
            result=self.obj.experimental_memory_charge()
            self.assertEqual(check.call_count,2)
            return result

    def test_current_charge_and_events_are_sampled(self):
        result=self.observe(b'400\n',b'low 0\nhigh 0\nmax 0\noom 0\noom_kill 0\n')
        self.assertEqual(result['current_bytes'],400)
        self.assertEqual(result['memory_max_bytes'],1000)
        self.assertIn('excludes host baseline',result['scope'])

    def test_unknown_delegated_or_oom_charge_is_refused(self):
        good=b'max 0\noom 0\noom_kill 0\n'
        cases=((b'max\n',good,self.info),(b'0\n',good,self.info),(b'1001\n',good,self.info),
               (b'400\n',b'max 1\noom 0\noom_kill 0\n',self.info),
               (b'400\n',b'max 0\noom 0\noom 0\noom_kill 0\n',self.info),
               (b'400\n',good,SimpleNamespace(st_uid=1000,st_mode=0o644)))
        for current,events,info in cases:
            with self.subTest(current=current,events=events,uid=info.st_uid), self.assertRaises(RuntimeError):
                self.observe(current,events,info)

    def test_memory_breakdown_preserves_overlapping_counters(self):
        with patch.object(self.obj,'check') as check, patch.object(domain,'read_bounded',return_value=(b'anon 10\nfile 300\nshmem 200\n',self.info)):
            result=self.obj.experimental_memory_breakdown()
        self.assertEqual(check.call_count,2)
        self.assertEqual((result['anon_bytes'],result['file_bytes'],result['shmem_bytes']),(10,300,200))
        self.assertIn('file includes shmem',result['scope'])

    def test_memory_breakdown_rejects_missing_duplicate_and_delegated(self):
        cases=((b'anon 1\nfile 2\n',self.info),
               (b'anon 1\nfile 2\nshmem 3\nshmem 4\n',self.info),
               (b'anon 1\nfile 2\nshmem 3\n',SimpleNamespace(st_uid=1000,st_mode=0o644)))
        for raw,info in cases:
            with self.subTest(raw=raw,uid=info.st_uid), patch.object(self.obj,'check'), \
                    patch.object(domain,'read_bounded',return_value=(raw,info)), self.assertRaises(RuntimeError):
                self.obj.experimental_memory_breakdown()


class ProducerSecurityTests(unittest.TestCase):
    def setUp(self):
        self.status={"CapInh":"0000000000000000", "CapPrm":"0000000000000000",
                     "CapEff":"0000000000000000", "CapBnd":"0000000000000000",
                     "CapAmb":"0000000000000000", "NoNewPrivs":"1"}

    def test_capability_free_root_init_is_admitted_for_protected_lease_access(self):
        domain.validate_producer_security(1,0,0,self.status)

    def test_unprivileged_init_remains_admitted(self):
        domain.validate_producer_security(1,1000,1000,self.status)

    def test_wrong_identity_or_capabilities_are_refused(self):
        cases=((2,0,0,self.status), (1,0,1000,self.status))
        for pid,uid,euid,status in cases:
            with self.subTest(pid=pid,uid=uid,euid=euid), self.assertRaises(RuntimeError):
                domain.validate_producer_security(pid,uid,euid,status)
        for field in ("CapInh","CapPrm","CapEff","CapBnd","CapAmb"):
            status=dict(self.status);status[field]="0000000000000001"
            with self.subTest(field=field), self.assertRaises(RuntimeError):
                domain.validate_producer_security(1,0,0,status)

    def test_no_new_privileges_is_required(self):
        status=dict(self.status);status["NoNewPrivs"]="0"
        with self.assertRaisesRegex(RuntimeError,"can gain privileges"):
            domain.validate_producer_security(1,0,0,status)

class AdmissionTests(unittest.TestCase):
    def setUp(self):
        self.request={"schema":domain.SCHEMA,"nonce":"a"*64,"source":{"bytes":17,"sha256":"b"*64},
                      "producer":{"pid":1,"start_ticks":100,"cgroup":{"identity":[31,123]}},
                      "input_created":False}
        self.ack={"schema":domain.SCHEMA,"request":copy.deepcopy(self.request),
                  "host":{"container_id":"c"*64,"init_host_pid":321,"input_shmem_bytes":0,
                          "controls_protected":True,"trust_scope":"trusted host kernel/runtime preserves controls"}}
    def test_valid_bound_ack(self):
        domain.validate_ack(self.ack,self.request)
    def test_nonce_source_and_generation_mismatch(self):
        for key,value in (("nonce","d"*64),("source",{"bytes":18,"sha256":"b"*64}),
                          ("producer",{"pid":1,"start_ticks":99}),("input_created",True)):
            with self.subTest(key=key):
                ack=copy.deepcopy(self.ack);ack["request"][key]=value
                with self.assertRaises(RuntimeError):domain.validate_ack(ack,self.request)
    def test_typed_host_fields(self):
        for key,value in (("input_shmem_bytes",False),("input_shmem_bytes",4096),("controls_protected",1),
                          ("controls_protected",False),("init_host_pid",True),("init_host_pid",0),
                          ("container_id","bad"),("trust_scope","untrusted")):
            with self.subTest(key=key,value=value):
                ack=copy.deepcopy(self.ack);ack["host"][key]=value
                with self.assertRaises(RuntimeError):domain.validate_ack(ack,self.request)
    def test_schema_extra_missing_and_duplicate_fields(self):
        for mutate in (lambda a:a.update(extra=True),lambda a:a.pop("host"),
                       lambda a:a.update(schema="v0"),lambda a:a["host"].update(extra=True)):
            ack=copy.deepcopy(self.ack);mutate(ack)
            with self.assertRaises(RuntimeError):domain.validate_ack(ack,self.request)
        with self.assertRaises(RuntimeError):
            json.loads('{"nonce":"a","nonce":"b"}',object_pairs_hook=domain.unique_object)
    def test_boolean_cannot_replace_generation_integer(self):
        ack=copy.deepcopy(self.ack);ack["request"]["producer"]["pid"]=True
        with self.assertRaises(RuntimeError):domain.validate_ack(ack,self.request)
    def test_bounded_read_and_symlink_refusal(self):
        with tempfile.TemporaryDirectory() as tmp:
            p=Path(tmp)/"data";p.write_bytes(b"x"*17)
            self.assertEqual(domain.read_bounded(p,17)[0],b"x"*17)
            with self.assertRaises(RuntimeError):domain.read_bounded(p,16)
            link=Path(tmp)/"link";link.symlink_to(p)
            with self.assertRaises(OSError):domain.read_bounded(link)
    def test_barrier_no_ack_cancellation_preserves_ready(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp).resolve();control=root/"control";control.mkdir();out=root/"out";out.mkdir()
            calls=[]
            def cancel():
                calls.append("checked");raise TimeoutError("producer cancelled before allocation")
            with patch.object(domain,"readonly_mount",return_value={"identity":[1,2]}),patch.object(domain,"domain_snapshot",return_value=self.request["producer"]):
                with self.assertRaises(TimeoutError):
                    domain.AllocationDomain(control,"a"*64,out,self.request["source"],55<<30,(4,7),cancel)
            ready=json.loads((out/"allocation-domain-ready.json").read_text())
            self.assertFalse(ready["input_created"])
            self.assertEqual(calls,["checked"])
            self.assertEqual(sorted(p.name for p in out.iterdir()),["allocation-domain-ready.json"])
    def test_changed_admission_record_refused(self):
        obj=domain.AllocationDomain.__new__(domain.AllocationDomain)
        obj.memory_cap=55<<30;obj.initial_userns=(4,7);obj.before=self.request["producer"];obj.request=self.request
        obj.broker_heartbeat=None
        obj.ack_identity=[1,2,3,4,5];obj.ack_sha256="0"*64
        with tempfile.NamedTemporaryFile() as tmp:
            info=os.fstat(tmp.fileno())
            with patch.object(domain,"domain_snapshot",return_value=obj.before),patch.object(obj,"read_ack",return_value=(self.ack,b"modified",info)):
                with self.assertRaisesRegex(RuntimeError,"record changed"):obj.check()
    def test_heartbeat_failure_refuses_before_ack_read(self):
        obj=domain.AllocationDomain.__new__(domain.AllocationDomain)
        obj.memory_cap=55<<30;obj.initial_userns=(4,7);obj.before=self.request["producer"]
        obj.broker_heartbeat=unittest.mock.Mock()
        obj.broker_heartbeat.check.side_effect=RuntimeError("stale broker heartbeat")
        with patch.object(domain,"domain_snapshot",return_value=obj.before),patch.object(obj,"read_ack") as read:
            with self.assertRaisesRegex(RuntimeError,"stale broker heartbeat"):obj.check()
            obj.broker_heartbeat.check.assert_called_once_with()
            read.assert_not_called()
    def test_changed_domain_refused_before_ack_read(self):
        obj=domain.AllocationDomain.__new__(domain.AllocationDomain)
        obj.memory_cap=55<<30;obj.initial_userns=(4,7);obj.before=self.request["producer"]
        with patch.object(domain,"domain_snapshot",return_value={"wrong":"domain"}),patch.object(obj,"read_ack") as read:
            with self.assertRaisesRegex(RuntimeError,"domain identity"):obj.check()
            read.assert_not_called()

if __name__=="__main__":unittest.main()
