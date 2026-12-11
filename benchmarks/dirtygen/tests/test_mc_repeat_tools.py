"""MC REPEAT wire, ELF identity, independent trace audit and YAML contracts."""
import copy
import io
import json
from pathlib import Path
import struct
import tempfile
import unittest
from unittest.mock import patch

from tools.reporting import wp_measurement as report
from tools.reporting import wp_epoch, epoch
from tools.audits import wp_measurement as elf_audit
from tools.audits import wp_measurement_trace as trace_audit
from tools.analysis import wp_epoch_compare as compare
from tools.shared.input_files import read
from tools.shared.analysis_inputs import load_sources
from tests.test_wp_measurement import measurement_document, encode
from tests.test_epoch_report import trace_lines

BENCH = Path(__file__).resolve().parents[1]
PLANS = BENCH / 'experiments/plans'


def document(workload='repeat-shared', harts=2, operations=8, backend='wp-dirty',
             bitmap_winner=0, transition_winner=0, contenders=None):
    source = measurement_document('mc')
    name = report.WORKLOADS[workload]
    private = workload == 'repeat-private'
    dirty = harts if private else 1
    source['begin'].update(workload=name, hart_count=harts, repeat_operations=operations,
                           harvest_backend=report.BACKENDS[backend][0],
                           runtime_mode=report.BACKENDS[backend][1])
    source['begin'] = {k: source['begin'][k] for k in report.REPEAT_BEGIN_FIELDS}
    template = source['harts'][0]
    source['harts'], source['order'] = [], []
    fault_fields = ('wp_faults','unique_faults','duplicate_faults','pte_transitions','fault_hfences','retry_count')
    hpm = ('d_transitions','committed_appends','pte_cas_attempts','cas_retries')
    samples = []
    for ordinal, sample in enumerate(source['samples']):
        sample.update(workload=name, hart_count=harts, repeat_operations=operations,
                      total_operations=harts*operations, distinct_dirty_pages=dirty,
                      canonical_dirty_pages=dirty, canonical_bitmap0=(1<<dirty)-1,
                      expected_bitmap0=(1<<dirty)-1, hfence_acks=harts, reset_acks=harts,
                      rearm_pages=dirty, reprotect_pages=dirty,
                      harvest_backend=report.BACKENDS[backend][0],runtime_mode=report.BACKENDS[backend][1])
        logs = dirty if backend=='shdlt' else 0
        sample.update(idx_after_total=logs,raw_log_entries=logs,committed_log_entries=logs)
        sample.update({k:0 for k in fault_fields+hpm})
        source['order'].append(('sample',ordinal,None))
        for hart in range(harts):
            row = copy.deepcopy(template)
            instret = 5*operations+5 if backend=='shdlt' else 5*operations+200
            row.update(sample=ordinal,hart=hart,warmup=int(ordinal==0),repetition=max(0,ordinal-1),
                       operations=operations,hfence_done=ordinal+1,reset_done=ordinal+1,
                       cycle_start=100+hart*10000,cycle_end=110+hart*10000,
                       instret_start=1000,instret_end=1000+instret,workload_instret=instret)
            row.update({k:0 for k in fault_fields+hpm})
            if backend=='wp-dirty':
                f = int(private or contenders is None or hart in contenders)
                u = int(private or hart==bitmap_winner)
                t = int(private or hart==transition_winner)
                row.update(wp_faults=f,unique_faults=u,duplicate_faults=f-u,pte_transitions=t,
                           fault_hfences=f,retry_count=f,idx_after=0)
            else:
                commit = int(private or hart==transition_winner)
                attempt = int(private or contenders is None or hart in contenders)
                row.update(idx_after=commit,d_transitions=commit,committed_appends=commit,
                           pte_cas_attempts=attempt,cas_retries=attempt-commit)
            for k in fault_fields+hpm: sample[k]+=row[k]
            source['harts'].append(row)
            source['order'].append(('hart',ordinal,hart))
        samples.append({k:sample[k] for k in report.REPEAT_SAMPLE_FIELDS})
    source['samples']=samples
    return source


def validate(doc):
    begin=doc['begin']
    return report.validate_console(report.parse_console(io.StringIO(encode(doc,'mc')),'mc'),
        'mc',begin['workload'].lower().replace('_','-'),begin['repeat_operations'],
        begin['hart_count'], 'wp-dirty' if begin['harvest_backend']=='WP_DIRTY' else 'shdlt')


class RepeatParserTest(unittest.TestCase):
    def test_all_selections_and_wire_shapes(self):
        for workload in report.REPEAT_WORKLOADS:
            for harts in (1,2,4):
                for r in (1,8,128,4096):
                    for backend in report.BACKENDS:
                        with self.subTest(workload=workload,harts=harts,r=r,backend=backend):
                            result=validate(document(workload,harts,r,backend))
                            self.assertEqual(result['value'],r)
                            self.assertEqual(len(result['samples']),6)
                            self.assertEqual(result['samples'][0]['total_operations'],harts*r)
                            for row in result['samples']:
                                for field in report.NOT_COLLECTED_FIELDS:
                                    self.assertIsNone(row[field])
                                    self.assertEqual(row['collection_status'][field],'NOT_COLLECTED')

    def test_shared_winners_and_observers_are_not_fixed(self):
        validate(document(harts=4,bitmap_winner=3,transition_winner=1,contenders={1,3}))
        validate(document(harts=4,backend='shdlt',transition_winner=3,contenders={3}))
        validate(document(harts=4,backend='shdlt',transition_winner=1,contenders={0,1,3}))

    def test_repeat_identity_and_wire_fields(self):
        for field in ('repeat_operations','workload','total_operations','distinct_dirty_pages'):
            doc=document()
            if field=='workload': doc['samples'][0][field]='SAME_PTE'
            else: doc['samples'][0][field]+=1
            with self.subTest(field=field),self.assertRaises(report.ReportError):
                report.validate_console(doc,'mc','repeat-shared',8,2,'wp-dirty')
        doc=document()
        with self.assertRaisesRegex(report.ReportError,'BEGIN repeat_operations'):
            report.validate_console(doc,'mc','repeat-shared',4096,2,'wp-dirty')
        for place in ('begin','sample'):
            doc=document(); row=doc['begin'] if place=='begin' else doc['samples'][0]
            row.pop('repeat_operations')
            with self.assertRaises(report.ReportError): validate(doc)
        doc=document(); doc['samples'][0]['register_errors']=0
        with self.assertRaises(report.ReportError): validate(doc)
        with self.assertRaises(wp_epoch.ReportError):
            wp_epoch.parse_console(io.StringIO(encode(document(),'mc')),'mc')

    def test_functional_and_arithmetic_negatives(self):
        for backend in report.BACKENDS:
            for field in ('canonical_bitmap0','expected_bitmap0','rearm_pages','reprotect_pages',
                          'hfence_acks','reset_acks','idx_after_total','raw_log_entries','committed_log_entries',
                          'pte_entries_scanned','duplicates','data_errors','pte_errors','missing','extra',
                          'wp_faults','unique_faults','duplicate_faults','pte_transitions','fault_hfences',
                          'retry_count','d_transitions','committed_appends','pte_cas_attempts','cas_retries'):
                doc=document(backend=backend); doc['samples'][0][field]+=1
                with self.subTest(backend=backend,field=field),self.assertRaises(report.ReportError): validate(doc)
        for field in ('operations','scause','done','hfence_done','reset_done','idx_before','idx_reset',
                      'warmup','repetition','hart','cycle_end','instret_end'):
            doc=document(); doc['harts'][0][field]+=1
            with self.subTest(field=field),self.assertRaises(report.ReportError):
                report.validate_console(doc,'mc','repeat-shared',8,2,'wp-dirty')

    def test_all_timing_boundaries_are_checked_on_public_path(self):
        from tools.reporting import wp_epoch_timing as timing
        for field in timing.BOUNDARY_FIELDS+timing.TIMING_FIELDS+('workload_cycles','hart0_cycle_start'):
            doc=document(); doc['samples'][0][field]+=1
            with self.subTest(field=field),self.assertRaises(report.ReportError): validate(doc)
        doc=document(backend='shdlt')
        doc['harts'][0]['workload_instret']+=1; doc['harts'][0]['instret_end']+=1
        with self.assertRaisesRegex(report.ReportError,'instret'): validate(doc)

    def test_private_events_are_per_hart_and_shared_faults_cannot_repeat(self):
        for workload in report.REPEAT_WORKLOADS:
            doc=document(workload=workload)
            row=doc['harts'][0]
            row.update(wp_faults=2,duplicate_faults=row['duplicate_faults']+1,fault_hfences=2,retry_count=2)
            for field in ('wp_faults','duplicate_faults','fault_hfences','retry_count'): doc['samples'][0][field]+=1
            with self.assertRaises(report.ReportError): validate(doc)


class RepeatIdentityAndTraceTest(unittest.TestCase):
    def test_yaml_audit_adapter_disabled_trace_and_execution_binding(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d)
            samples=validate(document(harts=1))
            expected=dict(workload='repeat-shared',value=8,hart_count=1,backend='wp-dirty')
            source=dict(id='fixture',output='report.json',expected=expected,
                        execution_record='execution.json',console='console.log')
            argv=['--environment','perf-mc-h1','--seed','2','--fail-after','2000000000',
                  '--dbus-ready-factor','1.01','--memory-latency','0','--load-elf','fixture.elf',
                  '--no-rvls-check']
            record=dict(task_id='fixture',argv=argv,exit_code=0,timed_out=False,interrupted=False,ended_at='done')
            plan=dict(parsing_inputs='parsing.json',execution_inputs='tasks.json',pairs=[])
            for name,data in [('report.json',samples),('execution.json',record),
                              ('parsing.json',{'parsing':{'sources':[source]}}),
                              ('tasks.json',{'execution':{'tasks':[dict(id='fixture',argv=argv)]}})]:
                (root/name).write_text(json.dumps(data))
            with patch.object(trace_audit,'audit_repeat_selection',return_value={'status':'PASS'}):
                result=trace_audit.audit(plan,root)
                self.assertEqual(result['sources']['fixture']['trace']['status'],'NOT_COLLECTED')
                for flag in ('--no-rvls-check','--seed'):
                    changed=copy.deepcopy(record)
                    if flag=='--no-rvls-check': changed['argv'].remove(flag)
                    else: changed['argv'][changed['argv'].index(flag)+1]='17'
                    (root/'execution.json').write_text(json.dumps(changed))
                    with self.assertRaises(ValueError): trace_audit.audit(plan,root)
                (root/'execution.json').write_text(json.dumps(record))
                (root/'tracer.log').write_text('stale trace')
                with self.assertRaisesRegex(ValueError,'disabled trace'):
                    trace_audit.audit(plan,root)
                # The same adapter must actually call the full checker for RVLS.
                layout=dict(harts=1,epoch_start=0x80001000,epoch_end=0x80002000,
                            timed_start=0x10,timed_end=0x20)
                lines=[f"rv commit 0 {layout[field]:016x} 00000013"
                       for _ in range(6) for field in ('epoch_start','timed_start','timed_end','epoch_end')]
                traced=[v for v in argv if v!='--no-rvls-check']+['--with-rvls-log','--trace-output','tracer.log']
                (root/'tasks.json').write_text(json.dumps({'execution':{'tasks':[dict(id='fixture',argv=traced)]}}))
                record['argv']=traced
                (root/'execution.json').write_text(json.dumps(record))
                with patch.object(epoch,'symbol_values',return_value={}),patch.object(epoch,'trace_layout',return_value=layout):
                    (root/'tracer.log').write_text('\n'.join(lines))
                    self.assertEqual(trace_audit.audit(plan,root)['sources']['fixture']['trace']['status'],'PASS')
                    (root/'tracer.log').write_text('\n'.join(lines[:-1]))
                    with self.assertRaisesRegex(RuntimeError,'incomplete'):
                        trace_audit.audit(plan,root)

    def test_artifact_pair_missing_duplicate_or_window_mismatch(self):
        row=dict(workload='repeat-private',hart_count=1,repeat_operations=8,
                 backend='wp-dirty',workload_sha256='a',timed_window_sha256='b',layout={})
        other=dict(row,backend='shdlt')
        specs=[dict(elf='wp.elf',expected={}),dict(elf='shdlt.elf',expected={})]
        with patch.object(elf_audit,'audit_repeat_selection',side_effect=[row,other]), \
                patch.object(elf_audit,'audit_repeat_static',return_value={'status':'PASS'}) as static:
            self.assertEqual(len(elf_audit.audit_repeat_selections(Path('.'),specs)),2)
            self.assertEqual(static.call_count,2)
        for rows in ([row],[row,row],[row,dict(other,timed_window_sha256='drift')]):
            with patch.object(elf_audit,'audit_repeat_selection',side_effect=rows):
                with self.assertRaises(elf_audit.AuditError):
                    elf_audit.audit_repeat_selections(Path('.'),specs[:len(rows)])

    def test_elf_selection_reads_r_and_rejects_optimized_or_wrong_identity(self):
        expected=dict(backend='shdlt',workload='repeat-private',hart_count=4,value=4096)
        values=[elf_audit.SELECTION_MAGIC['mc'],2,4,4,3,6,1,1]
        count=(4096).to_bytes(8,'little')
        self.assertEqual(elf_audit.audit_repeat_selection_bytes(struct.pack('<8Q',*values),count,expected)['rearm_impl'],'LEGACY_SHIFT_RESTART')
        for index in range(8):
            bad=values.copy(); bad[index]+=1
            with self.subTest(index=index),self.assertRaises(elf_audit.AuditError):
                elf_audit.audit_repeat_selection_bytes(struct.pack('<8Q',*bad),count,expected)
        with self.assertRaisesRegex(elf_audit.AuditError,'repeat_operations'):
            elf_audit.audit_repeat_selection_bytes(struct.pack('<8Q',*values),(8).to_bytes(8,'little'),expected)

    def test_mc_guest_counter_store_and_loop_contract(self):
        text = """
 fc: 00000000 fence rw,i
 100: 00000000 rdcycle s0
 104: 00000000 rdinstret s1
 108: 00000000 fence i,rw
 10c: 00000000 li t0,0
 110: 00000000 xor t1,a3,t0
 114: 00000000 sd t1,0(a0)
 118: 00000000 add a0,a0,a2
 11c: 00000000 addi t0,t0,1 # 1001 <address-annotation>
 120: 00000000 bltu t0,a1,110 <dirtygen_perf_mc_store_loop>
 124: 00000000 fence rw,irw
 128: 00000000 rdcycle t2
 12c: 00000000 rdinstret t3
 130: 00000000 fence i,rw
 148: 00000000 ecall
"""
        table = dict(dirtygen_perf_mc_guest_start=0xf0, dirtygen_perf_mc_guest_end=0x150,
                     dirtygen_perf_mc_timed_start=0x100, dirtygen_perf_mc_timed_end=0x130,
                     dirtygen_perf_mc_wp_guest_store=0x114)
        self.assertEqual(elf_audit.audit_repeat_guest(text,table)['shdlt_instret_contract'],'5*R+5')
        for before,after in [('sd t1,0(a0)','nop'),('rdcycle t2','nop'),
                             ('t0,a1,110','t0,a1,114'),('fence rw,i\n','fence rw,rw\n'),
                             ('148:','f4:'),('rdinstret t3','ecall')]:
            with self.subTest(before=before),self.assertRaises(elf_audit.AuditError):
                elf_audit.audit_repeat_guest(text.replace(before,after),table)
        with self.assertRaises(elf_audit.AuditError):
            elf_audit.audit_repeat_guest(text,dict(table,dirtygen_perf_mc_wp_guest_store=0x118))

    def test_shared_trace_uses_full_checker_and_slot_coverage(self):
        result=validate(document(backend='shdlt'))
        layout=dict(harts=2,epoch_start=0x80001000,epoch_end=0x80002000,timed_start=0x10,timed_end=0x20,
                    pte_base=0x81005080,tracked_physical=0x81200000,log_bases=[0x82010000,0x82810000],hart_pages=[0,0])
        lines=trace_lines(result,'shdlt-log',layout,1)
        with patch.object(epoch,'symbol_values',return_value={}),patch.object(epoch,'trace_layout',return_value=layout):
            checked=report.check_trace(iter(lines),result,Path('fixture.elf'))
            self.assertEqual(sum(s['superseded'] for s in checked['samples']),6)
            self.assertEqual(checked['slot_coverage'][0]['harts'][1]['committed_slots'],[])
            for bad in (lines[:-1],lines+['RVLS MISMATCH'],
                        [s.replace('superseded','committed') for s in lines]):
                with self.assertRaises(RuntimeError): report.check_trace(iter(bad),result,Path('fixture.elf'))
        # Global canonical equality alone must not permit another hart's page.
        wrong=copy.deepcopy(layout); wrong['hart_pages']=[1,0]
        with self.assertRaisesRegex(epoch.ReportError,'another hart'):
            epoch.check_trace(iter(lines),result,'shdlt-log',wrong)

    def test_mode_parity_ignores_natural_race_distribution_not_functional_fields(self):
        plan=read(PLANS/'mc-repeat-gate/audit.yaml')
        spec=next(p for p in plan['pairs'] if p['kind']=='mode')
        def row(doc):
            return dict(elf='same.elf',backend='wp-dirty',samples=validate(doc)['samples'],
                        selection=dict(workload_sha256='a',timed_window_sha256='b',layout={}),
                        command_contract={'--seed':'2'})
        left=row(document()); right=row(document(bitmap_winner=1,transition_winner=0))
        trace_audit.compare_sources(left,right,spec['equal_fields'],spec['hart_equal_fields'],same_backend=True)
        right['samples'][0]['canonical_bitmap0']=2
        with self.assertRaisesRegex(ValueError,'functional'):
            trace_audit.compare_sources(left,right,spec['equal_fields'],spec['hart_equal_fields'],same_backend=True)


class RepeatPlanAndComparisonTest(unittest.TestCase):
    def test_data_driven_matrices_and_shared_servers(self):
        reference={s['id']:s for s in read(PLANS/'wp-epoch-architecture/servers.yaml')['servers']}
        for family,builds,runs,groups,gate in (('mc-repeat-gate',24,48,24,True),('mc-repeat-architecture',48,96,48,False)):
            directory=PLANS/family
            build=read(directory/'build.yaml')['execution']; execution=read(directory/'execution.yaml')['execution']
            parse=read(directory/'parsing.yaml')['parsing']['sources']; comparison=read(directory/'comparison.yaml')
            self.assertEqual(len(build['tasks']),builds); self.assertEqual(len(execution['tasks']),runs)
            self.assertEqual(len(parse),runs); self.assertEqual(len(comparison['pairs']),groups)
            self.assertEqual(len(read(directory/'artifacts.yaml')['selections']),builds)
            self.assertNotIn('jobs',execution); self.assertNotIn('blocks',execution)
            self.assertEqual(len({t['id'] for t in execution['tasks']}),runs)
            self.assertEqual(len({t['output'] for t in execution['tasks']}),runs)
            for server in read(directory/'servers.yaml')['servers']: self.assertEqual(server,reference[server['id']])
            for task,source in zip(execution['tasks'],parse,strict=True):
                self.assertEqual(task['id'],source['id'])
                argv=task['argv']; h=source['expected']['hart_count']
                self.assertEqual(argv[argv.index('--environment')+1],f'perf-mc-h{h}')
                self.assertEqual('--with-rvls-log' in argv,gate)
                self.assertEqual('--trace-output' in argv,gate)
                self.assertEqual(task['timeout_seconds'],21660)
                self.assertEqual(argv[argv.index('--seed')+1],'2')
            audit=read(directory/'audit.yaml')
            self.assertEqual(sum(p['kind']=='mode' for p in audit['pairs']),24 if gate else 0)

    def test_pair_first_runtime_ratio_and_absolute_mean(self):
        wp=validate(document(backend='wp-dirty')); sh=validate(document(backend='shdlt'))
        fields=read(PLANS/'mc-repeat-architecture/comparison.yaml')['pairs'][0]['equal_fields']
        left={i:copy.deepcopy(wp['samples'][i+1]) for i in range(5)}
        right={i:copy.deepcopy(sh['samples'][i+1]) for i in range(5)}
        for i,(a,b) in enumerate(zip([2,100,100,100,2],[1,100,1,100,1])):
            for sample,value in ((left[i],a),(right[i],b)):
                sample['workload_cycles']=value; sample['epoch_cycles']=value+sample['pause_cycles']
        rows=compare.compare_pair(left,right,fields); summary=compare._group_summary(rows)
        self.assertEqual(summary['runtime_speedup']['median'],2)
        self.assertEqual(summary['wp-dirty_workload_cycles']['mean'],60.8)
        self.assertNotEqual(summary['runtime_speedup']['median'],100/1)
        right[0]['workload_cycles']=0; right[0]['epoch_cycles']=right[0]['pause_cycles']
        self.assertIsNone(compare.compare_pair(left,right,fields)[0]['runtime_speedup'])
        right[0]['repeat_operations']=4096
        with self.assertRaisesRegex(ValueError,'repeat_operations'): compare.compare_pair(left,right,fields)

    def test_selected_loader_excludes_warmup_and_rejects_repetition_or_r_drift(self):
        with tempfile.TemporaryDirectory() as d:
            root=Path(d); doc=validate(document()); path=root/'report.json'
            spec=dict(id='repeat',report='report.json',samples_path=['samples'],repetitions=list(range(5)),expected={'repeat_operations':8})
            path.write_text(json.dumps(doc))
            self.assertEqual(len(load_sources([spec],root)['repeat']),5)
            for mutate in (lambda x:x['samples'].pop(),lambda x:x['samples'].append(copy.deepcopy(x['samples'][1])),lambda x:x['samples'][1].update(repeat_operations=1)):
                bad=copy.deepcopy(doc); mutate(bad); path.write_text(json.dumps(bad))
                with self.assertRaises(ValueError): load_sources([spec],root)


if __name__=='__main__':
    unittest.main()
