"""Agent + Monkey bo sung (port tu pilot B6.9 sang sandbox/). Bo cac test chi danh cho pilot:
khoa 3 APK doi chung (TARGETS, expected.json) va nhom doi chung Monkey-only cua run_sample."""
import hashlib, unittest, json, subprocess, tempfile
from types import SimpleNamespace
from unittest.mock import Mock, MagicMock, patch
from pathlib import Path
from sandbox.agent import Agent, ScriptedModel
from sandbox.models import openai_compatible
from sandbox.adb import AdbDriver, AdbError
from sandbox import monkey as mk
from tests.test_run_sample import rs as r
import sandbox
SANDBOX=Path(sandbox.__file__).parent
P="com.martinmimigames.littlemusicplayer"
XML=f'<hierarchy><node package="{P}" class="Button" bounds="[0,0][100,60]" clickable="true"/></hierarchy>'
TWO_XML=XML.replace('</hierarchy>',f'<node package="{P}" class="Button" bounds="[100,0][200,60]" clickable="true"/></hierarchy>')
LABEL=XML.replace('clickable="true"', 'text="label"')
TAP='{"action":"tap","target":0}'
def found(pkg):
    """Focus record as AdbDriver.focus() returns it."""
    return {"package":pkg, "kind":"app" if pkg else "null", "raw":"test"}
def set_focus(d, value):
    """focus() and foreground() read ONE sequence. The last value repeats, as on a real screen."""
    seq=list(value) if isinstance(value,list) else [value]
    step=lambda: seq.pop(0) if len(seq)>1 else seq[0]
    d.foreground.side_effect=step
    d.focus.side_effect=lambda: found(step())
class Tests(unittest.TestCase):
    def go(self,xml=XML,fg=P,reply=TAP,n=3):
        d=self.d=Mock()
        set_focus(d,fg)
        if isinstance(xml,list): d.dump_ui.side_effect=xml
        else: d.dump_ui.return_value=xml
        m=self.m=ScriptedModel([reply]*n)
        return Agent(d,P,m,max_steps=n,min_steps=1).run()
    def test_empty(self):
        t=self.go(LABEL,n=23)
        self.assertEqual((t["ui_states"],t["blind_steps"],t["model_calls"],t["distinct_screens"]),({"filtered_empty":3},0,0,0))
        self.d.tap.assert_not_called()
    def test_dump(self):
        t=self.go([TimeoutError(),LABEL,LABEL])
        self.assertEqual(t['ui_states'],{'dump_error':1,'filtered_empty':2})
    def test_xml(self):
        self.assertEqual(self.go('<bad')['ui_states'],{'parse_error':3})
    def test_no_nodes(self):
        self.assertEqual(self.go('<hierarchy/>')['ui_states'],{'no_nodes':3})
    def test_no_bounds(self):
        self.assertEqual(self.go('<hierarchy><node/></hierarchy>')['ui_states'],{'no_bounds':3})
    def test_other(self):
        for f in ('android',None,'com.android.settings'):
            self.assertEqual(self.go(fg=f)['model_calls'],0)
            self.d.tap.assert_not_called()
    def test_focus(self):
        self.assertEqual(self.go(fg=[P,None])['stop_reason'],'focus_timeout')
        self.d.tap.assert_not_called()
    def test_recover(self):
        self.assertEqual(self.go([ValueError(),LABEL,XML,XML],n=3)['model_steps'],1)
        self.d.tap.assert_called_once_with(50,30)
    def test_bad(self):
        for bad in ('{"action": home}', '{"action":"tap","target":true}', '{"action":"tap","target":7}', '{"action":"done"}'):
            self.assertEqual(self.go(reply=bad)['rejected'],3)
            self.d.tap.assert_not_called()
    def test_unsafe(self):
        for attr in ('enabled="false"','password="true"','text="reset"'):
            self.assertEqual(self.go(XML.replace('class=',attr+' class='))['ui_states'],{'no_safe_target':3})
    def test_foreign_node(self):
        self.assertEqual(self.go(XML.replace(P,'android'))['model_calls'],0)
    def test_http(self):
        opener=MagicMock()
        opener.return_value.__enter__.return_value.read.return_value=json.dumps({'choices':[{'message':{'content':TAP}}]}).encode()
        self.assertEqual(openai_compatible('http://localhost:11434/v1','test',opener=opener)([]),TAP)
        self.assertEqual(json.loads(opener.call_args.args[0].data)['response_format'],{'type':'json_object'})
    def test_adb(self):
        dev=AdbDriver("test",runner=Mock(return_value=SimpleNamespace(returncode=42)))
        dev.focus=lambda:found(P)
        self.assertEqual(Agent(dev,P,None).run()['steps'][0]['code'],42)
    def test_summary(self):
        with tempfile.TemporaryDirectory() as folder:
            d=Mock()
            set_focus(d,P)
            d.dump_ui.return_value=LABEL
            a=SimpleNamespace(steps=3,min_steps=1,seed=42,duration=90,driver="agent",model="test")
            t=r.run_agent(d,P,None,a,folder)
            self.assertEqual(t['model_calls'],0)
            self.assertEqual(t['app_readable_screens'],0)
            self.assertNotIn('label',Path(folder,'agent_trace.json').read_text())
    def test_repeat(self):
        t=self.go()
        self.assertEqual(t["stop_reason"],"explored_all")
        self.assertEqual(t["after_tap"],{"unchanged":2})
        self.assertEqual(self.d.tap.call_count,2)
        self.assertEqual(r.ui_result(t),"no_change_confirmed")
    def test_toggle(self):
        pause=XML.replace('class=', 'text="Pause" class=')
        t=self.go([XML,XML,pause,pause],n=2)
        self.assertEqual(t["after_tap"],{"changed":1,"unobserved":1})
        self.assertEqual(t["distinct_screens"],1)
        self.assertEqual(r.ui_result(t),"change_observed")
    def test_stale(self):
        pause=XML.replace('class=', 'text="Pause" class=')
        t=self.go([XML,pause]*3,n=6)
        self.assertEqual((t["stop_reason"],t["step_count"]),("stale_ui",3))
        self.d.tap.assert_not_called()
    def test_wait_limit(self):
        t=self.go(reply='{"action":"wait"}',n=6)
        self.assertEqual(t["stop_reason"],"wait_limit")
        self.assertEqual(r.ui_result(t),"no_tap")
    def test_lost_after_tap(self):
        t=self.go([XML,XML,LABEL,LABEL,LABEL],n=4)
        self.assertEqual(t["after_tap"],{"unobserved":1})
        self.assertEqual(r.ui_result(t),"no_change_confirmed")
    def test_empty_summary(self):
        self.assertEqual(r.ui_result(self.go(LABEL)),"no_model_call")
    def player(self, focus, xml=XML, replies=None):
        self.d=Mock()
        set_focus(self.d,focus)
        self.d.dump_ui.return_value=xml
        self.m=ScriptedModel(replies or [TAP]*6)
        return Agent(self.d,P,self.m,max_steps=6,min_steps=1).run()
    def test_picker_return(self):
        t=self.player([P]*3+[D,D,P])
        self.assertEqual((t["external"],t["stop_reason"]),("returned","no_alternative"))
        self.d.key.assert_called_once_with(4)
        self.assertEqual(self.d.dump_ui.call_count,3)
    def test_no_initial_back(self):
        self.player([D]*3)
        self.d.key.assert_not_called()
        self.d.dump_ui.assert_not_called()
    def test_focus_race(self):
        t=self.player([P]*3+[D,"android"])
        self.assertEqual(t["stop_reason"],"focus_changed")
        self.d.key.assert_not_called()
    def test_any_external_app_gets_back(self):
        for pkg in ("com.example.browser","com.android.permissioncontroller","com.android.launcher3"):
            t=self.player([P]*3+[pkg,pkg,P])
            self.d.key.assert_called_once_with(4)
            self.d.launch.assert_not_called()
            self.assertEqual((t["external_backs"],t["external_returns"]),({pkg:1},{pkg:1}))
            self.assertEqual(t["steps"][0]["external"],pkg)
    def test_stuck_picker(self):
        t=self.player([P]*3+[D])
        self.d.key.assert_called_once_with(4)
        self.d.launch.assert_called_once_with(P)
        self.assertEqual((t["external"],t["relaunches"],t["stop_reason"]),("relaunched",1,"external_stuck"))
        self.assertEqual(r.ui_result(t),"external_relaunched")
        self.assertEqual(self.d.dump_ui.call_count,2)
    def test_other_target(self):
        t=self.player(([P]*3+[D,D])*2+[P],TWO,[TAP,'{"action":"tap","target":1}'])
        self.assertEqual(self.d.key.call_count,2)
        self.assertEqual(t["taps"],2)
        self.assertEqual(r.ui_result(t),"external_targets_exhausted")
        self.d.tap.assert_called_with(150,30)
        self.assertEqual([e["i"] for e in json.loads(self.m.calls[1][1]["content"])["untrusted_screen"]["elements"]],[1])
    def test_prevent_repeat_picker(self):
        t=self.player([P]*3+[D,D]+[P]*3,TWO)
        self.assertEqual(t["rejected"],3)
        self.assertEqual(t["taps"],1)
    def test_return_without_change(self):
        t=self.player([P]*3+[D,D]+[P]*6,TWO,[TAP,'{"action":"tap","target":1}'])
        self.assertEqual(t["external"],"resumed")
        self.assertEqual(t["after_tap"],{"external":1,"unchanged":1})
        self.assertEqual(r.ui_result(t),"no_change_confirmed")
    def test_changed_after_resuming(self):
        d=Mock()
        set_focus(d,[P]*3+[D,D]+[P]*4)
        d.dump_ui.side_effect=[TWO]*4+[TWO.replace('class=', 'text="Pause" class=')]
        m=ScriptedModel([TAP,'{"action":"tap","target":1}','{"action":"wait"}'])
        t=Agent(d,P,m,max_steps=4,min_steps=1).run()
        self.assertEqual(t["external"],"resumed")
        self.assertEqual(r.ui_result(t),"change_observed")
        self.assertEqual(t["after_tap"],{"external":1,"changed":1})
    def test_target_detail(self):
        for value,why in [(None,"null"),(True,"boolean"),("0","string"),(1.0,"float"),(-1,"out_of_range"),([], "array"),({},"object")]:
            t=self.go(reply=json.dumps({"action":"tap","target":value}))
            self.assertEqual(t["steps"][0]["rejected"]["detail"],why)
            self.assertEqual(t["stop_reason"],"model_rejected")
            self.d.tap.assert_not_called()
    def test_missing_field(self):
        for body,why in [({"action":"tap"},"missing"),({"action":"tap","i":0},"missing_with_i")]:
            self.go(reply=json.dumps(body))
            self.assertEqual(json.loads(self.m.calls[1][1]["content"])["previous_rejection"],why)
            self.d.tap.assert_not_called()
    def test_dynamic_example(self):
        self.player([P]*3+[D,D]+[P]*3,TWO)
        for index in (0,1):
            msg=self.m.calls[index]
            self.assertIn('"target":'+str(index),msg[0]["content"])
            self.assertEqual(json.loads(msg[1]["content"])["allowed_targets"],list(range(index,2)))
    def test_correction(self):
        d=Mock()
        set_focus(d,P)
        d.dump_ui.return_value=TWO
        m=ScriptedModel(['{"action":"tap","i":0}', '{"action":"tap","target":1}'])
        t=Agent(d,P,m,max_steps=2,min_steps=1).run()
        self.assertEqual(t["rejected"],1)
        self.assertEqual(t["taps"],1)
        d.tap.assert_called_once_with(150,30)
    def multi(self, n, replies, transitions=None):
        d=self.d=Mock()
        set_focus(d,sum(([P]*3+[f,f] for f in (transitions or [D]*n)),[])+[P]*5)
        d.dump_ui.return_value="<hierarchy>"+"".join(
            f'<node class="Button" package="{P}" clickable="true" bounds="[{i*100},0][{i*100+90},90]"/>'
            for i in range(n))+"</hierarchy>"
        m=ScriptedModel([json.dumps(dict(action="tap",target=i)) for i in replies])
        return Agent(d,P,m,max_steps=12,min_steps=1).run()
    def test_four(self):
        t=self.multi(4,[0,1,2,3])
        self.assertEqual([r["allowed_targets"] for r in t["steps"] if r.get("model_called")],[[0,1,2,3],[1,2,3],[2,3],[3]])
        self.assertEqual((t["taps"],t["external_backs"],t["external_returns"]),(4,{D:4},{D:4}))
        self.assertEqual(r.ui_result(t),"external_targets_exhausted")
        self.assertEqual(self.d.dump_ui.call_count,9)
    def test_order(self):
        t=self.multi(4,[3,1,0,2])
        self.assertEqual(t["steps"][4]["allowed_targets"],[0,2])
        self.assertEqual(t["steps"][6]["allowed_targets"],[2])
    def test_limit(self):
        t=self.multi(5,range(5))
        self.assertEqual(self.d.key.call_count,4)
        self.assertEqual(r.ui_result(t),"external_limit")
    def test_second_focus_race(self):
        t=self.player([P]*3+[D,D]+[P]*3+[D,None],TWO,[TAP,'{"action":"tap","target":1}'])
        self.d.key.assert_called_once_with(4)
        self.assertEqual(t["stop_reason"],"focus_changed")
    def test_music_sequence(self):
        t=self.multi(4,[0,1,2,3],[D,D,S,D])
        self.assertEqual(t["steps"][6]["allowed_targets"],[3])
        self.assertEqual(t["external"],"returned")
        self.assertEqual(t["external_returns"],{D:3,S:1})
        self.assertEqual(t["after_tap"],{"external":4})
        self.assertEqual(self.d.dump_ui.call_count,9)
        self.assertEqual(self.d.tap.call_count,4)
        self.assertEqual(r.ui_result(t),"external_targets_exhausted")
    def test_settings_not_closed_twice(self):
        self.player([P]*3+[S])
        self.d.key.assert_called_once_with(4)
        self.assertEqual(self.d.dump_ui.call_count,2)
    def test_settings_focus_switch(self):
        t=self.player([P]*3+[S,D])
        self.d.key.assert_not_called()
        self.assertEqual(t["stop_reason"],"focus_changed")
    def test_shared_limit(self):
        t=self.multi(5,range(5),[S,D,S,D,S])
        self.assertEqual(self.d.key.call_count,4)
        self.assertEqual(t["external_backs"],{S:2,D:2})
        self.assertEqual(r.ui_result(t),"external_limit")
    def test_no_settings_from_wait(self):
        t=self.player([P]+[S]*3,replies=['{"action":"wait"}'])
        self.d.key.assert_not_called()
        self.assertEqual(t["external"],"not_seen")
    def test_settings_first(self):
        self.player([S]*3)
        self.d.key.assert_not_called()
        self.d.dump_ui.assert_not_called()
    # --- B6.6: waiting by time, focus classification ---
    def timed(self, timeline, replies=None, deadline=90, xml=TWO_XML, steps=6):
        """Fake clock. timeline(t_since_last_input) gives the focus record. One focus call costs 0.1 s."""
        now=[0.0]; last=[None]
        d=self.d=Mock()
        def focus():
            now[0]+=0.1
            return found(P) if last[0] is None else timeline(d, now[0]-last[0])
        mark=lambda *a: last.__setitem__(0,now[0])
        d.focus.side_effect=focus
        d.foreground.side_effect=lambda: focus()["package"]
        d.tap.side_effect=d.key.side_effect=d.launch.side_effect=mark
        d.dump_ui.return_value=xml
        self.m=ScriptedModel(replies or [TAP]*steps)
        return Agent(d,P,self.m,max_steps=steps,min_steps=1,deadline_s=deadline,clock=lambda:now[0],
                     sleep=lambda s: now.__setitem__(0,now[0]+s)).run()
    def test_slow_window_4289ms(self):
        """Real log 17/12: focus unclear, Settings displayed 4.289 s after START."""
        t=self.timed(lambda d,s: found(P) if d.key.called else found(S) if s>=4.289 else found(None))
        self.assertEqual(t["external_backs"],{S:1})
        self.assertEqual(t["external_returns"],{S:1})
        self.assertEqual(t["steps"][0]["after_tap"],"external")
        self.assertGreater(t["steps"][1]["settle_s"],3)
        self.assertNotIn("unknown_focus",t["ui_states"])
    def test_slow_own_screen(self):
        t=self.timed(lambda d,s: found(P) if s>=6 else found(None),steps=2,
                     replies=[TAP,'{"action":"tap","target":1}'])
        self.assertEqual(t["after_tap"],{"unchanged":1,"unobserved":1})
        self.d.key.assert_not_called()
    def test_focus_never_comes_back(self):
        t=self.timed(lambda d,s: found(None))
        self.assertEqual(t["stop_reason"],"focus_timeout")
        self.assertEqual(t["after_tap"],{"unobserved":1})
        self.assertEqual(self.d.tap.call_count,1)
        self.d.key.assert_not_called(); self.d.launch.assert_not_called()
        self.assertTrue(10<=t["steps"][-1]["settle_s"]<11.5)
        self.assertNotEqual(r.ui_result(t),"change_observed")
    def test_settle_respects_deadline(self):
        t=self.timed(lambda d,s: found(None),deadline=5)
        self.assertEqual(t["stop_reason"],"deadline")
        self.assertLess(t["elapsed_s"],6.5)
    def test_back_waits_for_slow_close(self):
        t=self.timed(lambda d,s: found(S) if not d.key.called or s<3 else found(P))
        self.d.key.assert_called_once_with(4)
        self.d.launch.assert_not_called()
        self.assertEqual(t["external_returns"],{S:1})
    def test_relaunch_after_app_left(self):
        home="com.android.launcher3"
        t=self.timed(lambda d,s: found(P) if d.launch.called else found(home))
        self.d.launch.assert_called_once_with(P)
        self.assertEqual((t["relaunches"],t["external_returns"]),(1,{home:1}))
    def test_slow_relaunch_from_home(self):
        """Back closes the app too: the launcher shows, and the app needs 4 s to come back."""
        home="com.android.launcher3"
        def line(d,s):
            if d.launch.called: return found(P if s>=4 else home)
            return found(home if d.key.called else D)
        t=self.timed(line)
        self.d.launch.assert_called_once_with(P)
        self.assertEqual((t["external_backs"],t["external_returns"]),({D:1},{D:1}))
        self.assertNotEqual(t["stop_reason"],"external_stuck")
    def test_relaunch_error_stops(self):
        d=Mock(); set_focus(d,[P]*3+[D]); d.dump_ui.return_value=XML
        d.launch.side_effect=TimeoutError()
        t=Agent(d,P,ScriptedModel([TAP]),max_steps=6,min_steps=1).run()
        self.assertEqual(t["stop_reason"],"execute_error")
    def test_crash_dialogs_stop_without_input(self):
        for kind in ("crash_dialog","anr_dialog"):
            t=self.timed(lambda d,s: {"package":None,"kind":kind,"raw":"x"})
            self.assertEqual(t["stop_reason"],kind)
            self.assertEqual(self.d.tap.call_count,1)
            self.d.key.assert_not_called(); self.d.launch.assert_not_called()
            self.assertNotEqual(r.ui_result(t),"change_observed")
    def test_step_has_time_and_raw_focus(self):
        t=self.timed(lambda d,s: found(P),steps=2)
        for row in t["steps"]:
            self.assertEqual((row["focus_kind"],row["focus_raw"]),("app","test"))
        self.assertLess(t["steps"][0]["t_s"],t["steps"][1]["t_s"])
    def test_raw_focus_never_reaches_model(self):
        self.timed(lambda d,s: found(P),steps=2)
        self.assertNotIn("focus_raw",json.dumps(self.m.calls))
    def test_focus_kinds(self):
        pre="  Display: mDisplayId=0\n"
        app="Window{1a2b u0 com.x.y/com.x.y.Main}"
        for text,package,kind in [
                (app,"com.x.y","app"),("null",None,"null"),
                ("Window{1 u0 Application Error: com.x.y}",None,"crash_dialog"),
                ("Window{1 u0 Application Not Responding: com.x.y}",None,"anr_dialog"),
                ("Window{1 u0 Splash Screen com.x.y}",None,"starting"),
                ("Window{1 u0 NotificationShade}",None,"other"),
                ("Window{1 u0 PopupWindow:12ab}",None,"popup")]:
            got=self.adb_focus(pre+"  mCurrentFocus="+text+"\n  mFocusedApp=ActivityRecord{9 u0 com.x.y/.Main t5}\n")
            self.assertEqual((got["package"],got["kind"]),(package,kind),text)
            self.assertIn("mFocusedApp=",got["raw"])
        self.assertEqual(self.adb_focus("nothing")["kind"],"missing")
    def test_focus_two_displays(self):
        got=self.adb_focus("  mCurrentFocus=null\n  mCurrentFocus=Window{1 u0 com.x.y/com.x.y.Main}\n")
        self.assertEqual((got["package"],got["kind"]),("com.x.y","app"))
    def test_focus_raw_is_bounded(self):
        got=self.adb_focus("  mCurrentFocus=Window{1 u0 \x1b[31m\u202e"+"A"*900+"}\n")
        self.assertLessEqual(len(got["raw"]),300)
        self.assertTrue(got["raw"].isascii() and got["raw"].isprintable())
    def test_spoofed_title_is_not_a_crash(self):
        got=self.adb_focus("  mCurrentFocus=Window{1 u0 com.evil.app/Application Error: com.x}\n")
        self.assertEqual((got["package"],got["kind"]),("com.evil.app","app"))
    def adb_focus(self, text):
        out=SimpleNamespace(returncode=0,stdout=text.encode())
        dev=AdbDriver("test",runner=Mock(return_value=out))
        got=dev.focus()
        self.assertEqual(dev.foreground(),got["package"])
        return got
    def test_no_package_specific_logic(self):
        src=Path(SANDBOX,"agent.py").read_text(encoding="utf-8")
        for name in ("martinmimigames","documentsui","com.android.settings"):
            self.assertFalse(name in src,name)
    def test_design_names(self):
        self.assertEqual([r.design(SimpleNamespace(driver=d,monkey_fallback=f)) for d,f in (("agent",False),("agent",True),("monkey",False))],
                         ["agent_only","agent_plus_monkey","monkey_only"])
    def test_agent_has_no_access_to_ground_truth(self):
        for f in (Path(SANDBOX,n+".py") for n in ("agent","monkey","adb","ui_tree","models")):
            src=f.read_text(encoding="utf-8")
            for word in ("AWControl","logcat","expected.json","androwall","grade","HomeScreen","open_detail"):
                self.assertNotIn(word,src,f.name)
class FakeApp:
    """A made-up app. screens: name -> {button id: effect}. Effects: "dead", "toggle", "next" (same layout,
    new text), "out" (another app), ("slow", s, effect) or the name of another screen."""
    def __init__(self, screens, back_at_root="com.example.launcher", back_works=True):
        self.ui, self.t, self.stack = screens, 0.0, [next(iter(screens))]
        self.on, self.page, self.out, self.later = set(), 0, None, None
        self.back_at_root, self.back_works, self.log = back_at_root, back_works, []
    def tick(self, s):
        self.t+=s
        if self.later and self.t>=self.later[0]:
            effect, self.later = self.later[1], None
            self.do(effect,None)
    def do(self, effect, name):
        if isinstance(effect,tuple): self.later=(self.t+effect[1],effect[2])
        elif effect=="toggle": self.on^={name}
        elif effect=="next": self.page+=1
        elif effect=="out": self.out="com.example.other"
        elif effect!="dead": self.stack.append(effect)
    def focus(self):
        self.tick(0.1)
        return found(self.out or P)
    def foreground(self): return self.focus()["package"]
    def dump_ui(self):
        self.tick(1)
        rows="".join(f'<node package="{P}" resource-id="{n}" class="Button" text="{n}{n in self.on}{self.page}" '
                     f'clickable="true" bounds="[0,{i*100}][200,{i*100+90}]"/>' for i,n in enumerate(self.ui[self.stack[-1]]))
        return f'<hierarchy><node package="{P}" class="Frame" bounds="[0,0][900,900]"/>{rows}</hierarchy>'
    def tap(self, x, y):
        name=list(self.ui[self.stack[-1]])[y//100]
        self.log.append(name)
        self.do(self.ui[self.stack[-1]][name],name)
    def key(self, code):
        self.log.append("BACK")
        if self.out: self.out=None
        elif len(self.stack)>1 and self.back_works: self.stack.pop()
        elif len(self.stack)==1: self.out=self.back_at_root
    def launch(self, pkg):
        self.log.append("LAUNCH"); self.out=None
class ExploreTests(unittest.TestCase):
    """Mock only: the real agent on a made-up app, never evidence about the VM."""
    def explore(self, app, pick=lambda allowed: allowed[0], steps=40, deadline=None):
        self.seen=[]
        def model(messages):
            app.tick(1)
            allowed=json.loads(messages[1]["content"])["allowed_targets"]
            self.seen.append(allowed)
            return json.dumps({"action":"tap","target":pick(allowed)})
        return Agent(app,P,model,max_steps=steps,min_steps=1,min_screens=1,deadline_s=deadline,
                     clock=lambda:app.t,sleep=app.tick).run()
    def test_dead_button_does_not_end_the_session(self):
        app=FakeApp({"a":dict(x="dead",y="dead",z="toggle")})
        self.explore(app)
        self.assertEqual(app.log[:3],["x","y","z"])
    def test_model_still_chooses_among_untried(self):
        app=FakeApp({"a":dict(x="dead",y="dead",z="dead")})
        t=self.explore(app,pick=lambda allowed: allowed[-1])
        self.assertEqual(app.log[:3],["z","y","x"])
        self.assertEqual(self.seen[:3],[[0,1,2],[0,1],[0]])
        self.assertTrue(all(s["source"]=="model" for s in t["steps"] if s["action"]["action"]=="tap"))
    def test_dead_button_is_dropped_after_two_tries(self):
        app=FakeApp({"a":dict(x="dead",y="dead")})
        t=self.explore(app)
        self.assertEqual(sorted(app.log),["x","x","y","y"])
        self.assertEqual(t["stop_reason"],"explored_all")
    def test_toggle_does_not_make_every_button_new(self):
        app=FakeApp({"a":dict(x="dead",s="toggle",y="dead")})
        self.explore(app)
        self.assertEqual(app.log[:3],["x","s","y"])
    def test_same_layout_with_new_content_can_go_on(self):
        app=FakeApp({"a":dict(n="next")})
        t=self.explore(app,steps=6)
        self.assertEqual((app.log,t["stop_reason"]),(["n"]*6,"max_steps"))
    def test_back_opens_another_branch(self):
        app=FakeApp({"a":dict(go="b",y="dead"),"b":dict(q="dead")})
        t=self.explore(app)
        self.assertEqual(app.log[:4],["go","q","BACK","y"])
        self.assertEqual(t["app_backs"],1)
        step=next(s for s in t["steps"] if s["action"]["action"]=="back")
        self.assertEqual((step["source"],step["action"]["scope"]),("policy","app"))
        self.assertEqual((t["external"],t["external_backs"]),("not_seen",{}))
    def test_no_back_on_the_first_screen(self):
        app=FakeApp({"a":dict(x="dead")})
        self.assertEqual(self.explore(app)["app_backs"],0)
        self.assertNotIn("BACK",app.log)
    def test_back_limit(self):
        ui={"a":{"go%d"%i:"b%d"%i for i in range(6)}}
        ui.update({"b%d"%i:{"q%d"%i:"dead"} for i in range(6)})
        app=FakeApp(ui)
        t=self.explore(app)
        self.assertEqual((app.log.count("BACK"),t["app_backs"],t["stop_reason"]),(3,3,"explored_all"))
    def test_back_without_effect_is_not_repeated(self):
        app=FakeApp({"a":dict(go="b",y="dead"),"b":dict(q="dead")},back_works=False)
        t=self.explore(app)
        self.assertEqual((app.log.count("BACK"),t["stop_reason"]),(1,"explored_all"))
    def test_back_that_leaves_the_app_is_followed_by_relaunch(self):
        app=FakeApp({"a":dict(go="b",y="dead"),"b":dict(q="dead")})
        tap=app.tap
        def replace(x,y):                      # the app closes its first screen: b is now the bottom one
            tap(x,y); app.stack=app.stack[-1:]
        app.tap=replace
        t=self.explore(app)
        self.assertEqual((app.log.count("BACK"),app.log.count("LAUNCH")),(1,1))
        self.assertEqual((t["relaunches"],t["app_backs"],t["external_backs"]),(1,1,{}))
    def test_back_is_not_sent_if_focus_moved(self):
        app=FakeApp({"a":dict(go="b",y="dead"),"b":dict(q="dead")})
        dump=app.dump_ui
        def moved():
            xml=dump()
            if app.log==["go","q"] and self.seen[-1]==[0]: app.gone=getattr(app,"gone",0)+1
            if getattr(app,"gone",0)==2: app.gone, app.out = 3, "com.example.other"
            return xml
        app.dump_ui=moved
        key=app.key; fronts=[]
        app.key=lambda c:(fronts.append(app.out),key(c))
        t=self.explore(app)
        self.assertEqual(fronts[0],"com.example.other")      # the existing way out of another app
        self.assertEqual(t["external_backs"],{"com.example.other":1})
    def test_known_way_is_preferred_to_back(self):
        app=FakeApp({"a":dict(go="b",go2="b",y="dead"),"b":dict(home="a")})
        t=self.explore(app)
        self.assertEqual(app.log[:5],["go","home","go2","home","y"])
        self.assertEqual(t["app_backs"],0)
        self.assertEqual(t["choices"]["route"],1)
    def test_screen_without_any_target_is_left_with_back(self):
        app=FakeApp({"a":dict(go="b",y="dead"),"b":{}})
        self.explore(app)
        self.assertEqual(app.log[:3],["go","BACK","y"])
    def test_empty_first_screen_gets_no_input(self):
        app=FakeApp({"a":{}})
        t=self.explore(app)
        self.assertEqual((app.log,t["model_calls"],t["stop_reason"]),([],0,"ui_unavailable"))
    def test_late_screen_change_is_credited_to_its_tap(self):
        app=FakeApp({"a":dict(go=("slow",3.8,"b"),y="dead"),"b":dict(q="dead")})
        t=self.explore(app)
        self.assertEqual(t["steps"][0]["after_tap"],"changed")
        self.assertTrue(t["steps"][0]["late"])
        self.assertEqual(t["late_effects"],1)
        self.assertIn("q",app.log)
    def test_late_external_app_is_credited_to_its_tap(self):
        app=FakeApp({"a":dict(go=("slow",4.3,"out"),y="dead")})
        t=self.explore(app)
        self.assertEqual((t["steps"][0]["after_tap"],t["steps"][0]["external"]),("external","com.example.other"))
        self.assertEqual(app.log[:3],["go","BACK","y"])
        self.assertEqual(app.log.count("go"),1)
    def test_everything_explored_is_not_a_pass(self):
        app=FakeApp({"a":dict(go="b",y="dead"),"b":dict(home="a")})
        t=self.explore(app)
        self.assertEqual((t["stop_reason"],t["after_tap"]["changed"]>0),("explored_all",True))
        self.assertEqual(r.ui_result(t),"change_then_stop")
    def test_summary_reports_how_free_the_model_was(self):
        app=FakeApp({"a":dict(x="dead",y="dead")})
        t=self.explore(app)
        self.assertEqual((t["choices"],t["forced_choices"]),({"untried":2,"retry":2},2))
        source=Path(r.__file__).read_text(encoding="utf-8")
        for name in ("app_backs","choices","forced_choices","late_effects"): self.assertIn("'"+name+"'",source)
class MonkeyApp(FakeApp):
    """FakeApp plus Monkey. plan[n] is what round n+1 does: an effect of FakeApp, "nothing", "left", "crash" or "error"."""
    def __init__(self, screens, plan=(), cost=7, **kw):
        super().__init__(screens, **kw)
        self.plan, self.cost, self.rounds = list(plan), cost, []
    def monkey(self, package, seed, events, throttle_ms, limit_s, number, watch):
        self.rounds.append((package, seed, events, round(self.t,1)))
        self.log.append("MONKEY")
        what=self.plan.pop(0) if self.plan else "nothing"
        out={"exit":0,"injected":events,"crashed":False,"anr":False,"stopped":None}
        self.tick(self.cost)
        if what=="error": raise AdbError("x")
        if what=="crash": out.update(exit=3,injected=3,crashed=True)
        elif what=="left": self.out="com.example.other"
        elif what!="nothing": self.do(what,"m")
        out["stopped"]=watch()
        if out["stopped"]: out["injected"]=None
        return out
class HybridTests(unittest.TestCase):
    """Mock only, never evidence about the VM."""
    def explore(self, app, pick=lambda allowed: allowed[0], steps=40, deadline=None, monkey=True, seed=1):
        self.seen=[]
        def model(messages):
            app.tick(1)
            allowed=json.loads(messages[1]["content"])["allowed_targets"]
            self.seen.append(allowed)
            return json.dumps({"action":"tap","target":pick(allowed)})
        return Agent(app,P,model,max_steps=steps,min_steps=1,min_screens=1,deadline_s=deadline,seed=seed,monkey=monkey,
                     clock=lambda:app.t,sleep=app.tick).run()
    def test_off_by_default(self):
        app=MonkeyApp({"a":{}},["b"])
        t=self.explore(app,monkey=False)
        self.assertEqual((app.rounds,t["stop_reason"],t["monkey_rounds"]),([],"ui_unavailable",0))
        self.assertEqual(t["monkey_not_triggered_reason"],"disabled")
    def test_screen_without_targets_starts_a_round_and_the_agent_takes_over(self):
        app=MonkeyApp({"a":{},"b":dict(x="toggle",y="dead")},["b"])
        t=self.explore(app,deadline=90)
        self.assertEqual(app.log[:3],["MONKEY","x","y"])
        self.assertEqual(app.rounds[0][:3],(P,101,25))
        self.assertEqual(t["monkey_trigger_reason"],"no_targets")
        self.assertGreater(t["model_steps"],0)
        step=next(s for s in t["steps"] if s["action"]["action"]=="monkey")
        self.assertEqual((step["source"],step["ui_state"],step["step"]),("monkey","filtered_empty",2))
    def test_monkey_change_is_not_an_agent_result(self):
        app=MonkeyApp({"a":{},"b":dict(x="dead")},["b"])
        t=self.explore(app)
        self.assertNotIn("changed",t["after_tap"])
        self.assertNotEqual(r.ui_result(t),"change_observed")
    def test_explored_all_starts_a_round(self):
        app=MonkeyApp({"a":dict(x="dead"),"b":dict(y="dead")},["b"])
        t=self.explore(app)
        self.assertEqual(app.log[:4],["x","x","MONKEY","y"])
        self.assertEqual(t["monkey_trigger_reason"],"explored_all")
        self.assertEqual(t["after_tap"],{"unchanged":len([x for x in app.log if x in "xy"])})
    def test_agent_uses_back_before_monkey(self):
        app=MonkeyApp({"a":dict(go="b",y="dead"),"b":dict(q="dead")})
        self.explore(app)
        self.assertLess(app.log.index("BACK"),app.log.index("MONKEY"))
    def test_no_progress_stops_early_with_its_own_reason(self):
        app=MonkeyApp({"a":{}})
        t=self.explore(app,deadline=90)
        self.assertEqual((len(app.rounds),t["stop_reason"]),(2,"monkey_no_progress"))
        self.assertEqual([x["progress"] for x in t["monkey_log"]],[False,False])
        self.assertEqual([x[1] for x in app.rounds],[101,102])
    def test_round_limit(self):
        ui={"a":{}}; ui.update({"b%d"%i:{"k%d"%i:"dead"} for i in range(5)})
        app=MonkeyApp(ui,["b0","b1","b2","b3"])
        t=self.explore(app)
        self.assertEqual((len(app.rounds),t["stop_reason"]),(3,"monkey_round_limit"))
    def test_no_round_without_enough_time(self):
        app=MonkeyApp({"a":{}},["b"])
        t=self.explore(app,deadline=15)
        self.assertEqual((app.rounds,t["stop_reason"]),([],"ui_unavailable"))
        self.assertEqual(t["monkey_not_triggered_reason"],"not_enough_time")
        self.assertIsNone(t["monkey_trigger_reason"])
    def test_one_budget_and_overrun(self):
        app=MonkeyApp({"a":{}},cost=100)
        t=self.explore(app,deadline=90)
        self.assertEqual((t["stop_reason"],len(app.rounds)),("deadline",1))
        self.assertAlmostEqual(t["over_budget_s"],t["elapsed_s"]-90,places=1)
        self.assertGreater(t["over_budget_s"],0)
        self.assertEqual(t["monkey_log"][0]["progress"],None)
    def test_read_errors_never_start_monkey(self):
        for broken in (Mock(side_effect=TimeoutError()),Mock(return_value="<bad"),Mock(return_value="<hierarchy/>")):
            app=MonkeyApp({"a":{}},["b"]); app.dump_ui=broken
            t=self.explore(app)
            self.assertEqual((app.rounds,t["stop_reason"],t["monkey_not_triggered_reason"]),([],"ui_unavailable","ui_unreadable"))
    def test_two_errors_and_one_empty_screen_are_not_enough(self):
        app=MonkeyApp({"a":{}}); dump=app.dump_ui; n=[0]
        def flaky():
            n[0]+=1
            if n[0]<3: raise TimeoutError()
            return dump()
        app.dump_ui=flaky
        self.assertEqual((self.explore(app)["monkey_not_triggered_reason"],app.rounds),("ui_unreadable",[]))
    def test_lost_focus_and_model_errors_never_start_monkey(self):
        app=MonkeyApp({"a":dict(x="dead")}); app.focus=lambda:(app.tick(0.1),found(None))[1]
        t=self.explore(app)
        self.assertEqual((app.rounds,t["stop_reason"],t["monkey_not_triggered_reason"]),([],"focus_timeout","focus_lost"))
        app=MonkeyApp({"a":dict(x="dead")})
        t=Agent(app,P,Mock(side_effect=TimeoutError()),min_steps=1,monkey=True,clock=lambda:app.t,sleep=app.tick).run()
        self.assertEqual((app.rounds,t["stop_reason"],t["monkey_not_triggered_reason"]),([],"model_unavailable","model_error"))
    def test_agent_that_was_never_stuck(self):
        app=MonkeyApp({"a":dict(n="next")})
        t=self.explore(app,steps=4)
        self.assertEqual((app.rounds,t["monkey_not_triggered_reason"]),([],"agent_not_stuck"))
    def test_control_refused_by_the_agent_filter_blocks_monkey(self):
        app=MonkeyApp({"a":{"factory_reset":"dead"}},["b"])
        app.dump_ui=lambda: (app.tick(1),XML.replace("class=",'text="reset" class='))[1]
        t=self.explore(app)
        self.assertEqual((app.rounds,t["monkey_not_triggered_reason"]),([],"refused_control_on_screen"))
    def test_leaving_the_app_ends_the_session(self):
        app=MonkeyApp({"a":{}},["left"])
        t=self.explore(app)
        self.assertEqual((app.log,t["stop_reason"]),(["MONKEY"],"monkey_left_app"))
        self.assertEqual((t["monkey_log"][0]["stopped"],t["monkey_events_injected"],t["monkey_events_unknown_rounds"]),("other_app",0,1))
    def test_app_that_leaves_late_ends_the_session_too(self):
        app=MonkeyApp({"a":{}},[("slow",0.5,"out")])
        t=self.explore(app)
        self.assertEqual((app.log,t["stop_reason"]),(["MONKEY"],"monkey_left_app"))
    def test_crash_and_error_under_monkey(self):
        for what,stop in (("crash","monkey_app_crash"),("error","monkey_error")):
            app=MonkeyApp({"a":{}},[what])
            t=self.explore(app)
            self.assertEqual((app.log,t["stop_reason"]),(["MONKEY"],stop))
    def test_nothing_is_sent_if_focus_moved_before_the_round(self):
        app=MonkeyApp({"a":{}}); fg=app.foreground
        app.foreground=lambda: (fg(),"com.example.other")[1]
        t=self.explore(app)
        self.assertEqual((app.rounds,t["stop_reason"],t["monkey_not_triggered_reason"]),([],"focus_changed","focus_lost"))
    def test_who_found_which_screen(self):
        app=MonkeyApp({"a":{},"b":dict(go="c"),"c":dict(q="dead")},["b"])
        t=self.explore(app)
        self.assertEqual([t[k] for k in ("screens_at_launch","screens_discovered_by_agent","screens_discovered_by_monkey","screens_unattributed")],[1,1,1,0])
    def test_screen_without_a_known_cause_is_unattributed(self):
        app=MonkeyApp({"a":{},"b":{"q":"dead"}})
        app.later=(3.0,"b")                    # opens by itself, before any input
        t=self.explore(app,steps=6)
        self.assertEqual((t["screens_unattributed"],t["screens_discovered_by_agent"],t["screens_discovered_by_monkey"]),(1,0,0))
    def test_unknown_event_count_gives_monkey_no_screen(self):
        app=MonkeyApp({"a":{},"b":dict(q="dead")},["b"]); run=app.monkey
        app.monkey=lambda *a: dict(run(*a),injected=None,stopped="time_limit")
        t=self.explore(app)
        self.assertEqual((t["screens_discovered_by_monkey"],t["screens_unattributed"]),(0,1))
    def test_every_requested_statistic(self):
        app=MonkeyApp({"a":{},"b":dict(x="toggle")},["b"])
        t=self.explore(app,deadline=90)
        for k in ("agent_steps","model_calls","model_steps","policy_steps","monkey_rounds","monkey_events_requested","monkey_events_injected",
                  "monkey_trigger_reason","agent_time","monkey_time","adb_time","ui_dump_time","llm_time","total_elapsed_time",
                  "screens_discovered_by_agent","screens_discovered_by_monkey","screens_unattributed","stop_reason"):
            self.assertIn(k,t)
        self.assertEqual(t["agent_steps"],t["model_steps"]+t["policy_steps"])
        self.assertEqual(t["step_count"],t["agent_steps"]+t["monkey_rounds"])
        self.assertAlmostEqual(t["agent_time"]+t["monkey_time"],t["total_elapsed_time"],places=0)
        self.assertGreaterEqual(t["monkey_time"],7*t["monkey_rounds"])
        self.assertEqual(t["llm_time"],t["model_calls"])
        self.assertGreaterEqual(t["adb_time"],t["ui_dump_time"])
        self.assertTrue(all({"adb_s","dump_s","llm_s"}<=s.keys() for s in t["steps"]))
        source=Path(r.__file__).read_text(encoding="utf-8")
        self.assertIn("monkey_rounds",source)
class MonkeyOnlyTests(unittest.TestCase):
    def go(self, app, **kw):
        return mk.explore(app,P,seed=2,deadline_s=90,clock=lambda:app.t,sleep=app.tick,**kw)
    def test_same_rounds_until_time_is_used(self):
        app=MonkeyApp({"a":dict(x="dead")}); app.dump_ui=lambda: self.fail("no UI reading in the control group")
        t=self.go(app)
        self.assertEqual({x[:1]+x[2:3] for x in app.rounds},{(P,mk.EVENTS)})
        self.assertEqual([x[1] for x in app.rounds[:2]],[201,202])
        self.assertEqual((t["stop_reason"],t["model_calls"],t["agent_steps"]),("deadline",0,0))
        self.assertTrue(90-mk.ROUND_S-1<=t["elapsed_s"]<=90)
        self.assertIsNone(t["screens_discovered_by_monkey"])
        self.assertNotIn("after_tap",t)
    def test_stops_outside_the_app(self):
        app=MonkeyApp({"a":{}},["nothing","left"])
        self.assertEqual((self.go(app)["stop_reason"],len(app.rounds)),("monkey_left_app",2))
    def test_does_not_start_outside_the_app(self):
        app=MonkeyApp({"a":{}}); app.out="com.example.other"
        self.assertEqual((self.go(app)["stop_reason"],app.rounds),("monkey_left_app",[]))
class MonkeyDeviceTests(unittest.TestCase):
    def device(self, outs, rc=0):
        """outs: results of communicate(); an exception is raised."""
        proc=self.proc=Mock(returncode=rc)
        proc.communicate.side_effect=[x if isinstance(x,Exception) else (x,b"") for x in outs]
        self.popen=Mock(return_value=proc); self.run=Mock(return_value=SimpleNamespace(returncode=0,stdout=b""))
        return AdbDriver("test",runner=self.run,popen=self.popen)
    late=subprocess.TimeoutExpired("adb",1)
    def test_only_touches_inside_the_package(self):
        got=self.device([b"Events injected: 25\n"]).monkey(P,101,25,400,12,1,lambda:None)
        self.assertEqual(got,{"exit":0,"injected":25,"crashed":False,"anr":False,"stopped":None})
        line=self.popen.call_args.args[0][-1]
        for part in ("timeout -k 2 ","monkey -p ","--pct-touch 100"): self.assertIn(part,line)
        for bad in ("--ignore-","--pct-syskeys","settings","pm grant"): self.assertNotIn(bad,line)
        self.assertTrue(line.endswith(" ".join(["sh","1","12",P,"400","101","25"])))
    def test_left_app_is_killed_on_the_device(self):
        dev=self.device([self.late,b""],rc=137)
        got=dev.monkey(P,1,25,400,12,1,lambda:"other_app")
        self.assertEqual((got["stopped"],got["injected"]),("other_app",None))
        self.assertIn("pkill",self.run.call_args.args[0][-1])
    def test_time_limit_is_reported(self):
        self.assertEqual(self.device([b""],rc=124).monkey(P,1,25,400,12,1,lambda:None)["stopped"],"time_limit")
    def test_crash_is_reported(self):
        got=self.device([b"// CRASH: x (pid 1)\n** Monkey aborted due to error.\nEvents injected: 4\n"],rc=4).monkey(P,1,25,400,12,1,lambda:None)
        self.assertEqual((got["crashed"],got["injected"]),(True,4))
    def test_failed_start_is_an_error_not_zero_events(self):
        with self.assertRaises(AdbError): self.device([b"monkey: not found"],rc=127).monkey(P,1,25,400,12,1,lambda:None)
    def test_monkey_that_cannot_be_stopped(self):
        dev=self.device([self.late,self.late,(b"",b"")])
        with self.assertRaises(AdbError): dev.monkey(P,1,25,400,12,1,lambda:"other_app")
        self.proc.kill.assert_called_once()
    def test_bad_package(self):
        with self.assertRaises(ValueError): self.device([]).monkey("a;b",1,25,400,12,1,lambda:None)
    def test_scope(self):
        f=lambda pkg,kind,raw="": dict(package=pkg,kind=kind,raw=raw)
        for focus,want in [(f(P,"app"),None),(f("a.b","app"),"other_app"),(f(None,"null"),None),(f(None,"starting"),None),
                           (f(None,"other"),"system_window"),(f(None,"crash_dialog"),"crash_dialog"),
                           (f(None,"popup","mFocusedApp=ActivityRecord{1 u0 "+P+"/.Main t5}"),None),
                           (f(None,"popup","mFocusedApp=ActivityRecord{1 u0 a.b/.Main t5}"),"other_app")]:
            self.assertEqual(mk.scope(focus,P),want,focus)
S="com.android.settings"
D="com.android.documentsui"
TWO=TWO_XML
if __name__=='__main__': unittest.main()
