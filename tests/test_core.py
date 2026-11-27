from pathlib import Path
import zipfile
import importlib.util
import pytest

from ims_mgmt.modems import binding, channel, nt26, ml307x


def test_nt26_reconnect_only_correct_sim_context():
    sim='00101'+'0'*10; written=[]
    answers={'AT+CIMI':sim,'AT+CGDCONT?':'+CGDCONT: 2,"IPV6","ims"','AT+CGACT?':'+CGACT: 2,0','AT+QNETDEVCTL?':'+QNETDEVCTL: 0,0,0,0'}
    def cmd(s,t):
        if s not in answers:written.append(s)
        return answers.get(s,'')+'\r\nOK\r\n'
    with pytest.raises(RuntimeError):nt26.repair(cmd,sim[:-1]+'1')
    assert not written
    nt26.repair(cmd,sim);assert written==['AT+CGACT=1,2','AT+QNETDEVCTL=1,2,1']


def test_ml_requires_identity_and_preprovisioned_ims():
    queries=[]
    def cmd(s,t):
        queries.append(s);return {'AT+CGMM':'ML307X','AT+MDIALUP?':'+MDIALUP: 1,1,"2001:db8::2"','AT+CGDCONT?':'+CGDCONT: 1,"IPV6","internet"'}[s]+'\r\nOK\r\n'
    with pytest.raises(RuntimeError,match='provision'):channel.ML307X().prepare(cmd,{})
    assert queries==['AT+CGMM','AT+MDIALUP?','AT+CGDCONT?']
    with pytest.raises(RuntimeError,match='mismatch'):ml307x.ML307X(lambda *_:'other\r\nOK').identify()


def test_usb_pairing_rejects_other_modem(monkeypatch,tmp_path):
    monkeypatch.setattr(binding,'parent',lambda p:tmp_path/('net-parent' if 'net' in str(p) else 'tty-parent'))
    with pytest.raises(RuntimeError,match='mismatch'):binding.Binding('wwan0','/dev/ttyUSB1','nt26',tmp_path).verify()


def test_release_rejects_private_file(tmp_path):
    file=tmp_path/'example.whl'
    with zipfile.ZipFile(file,'w') as z:z.writestr('data/private.ini','fixture')
    path=Path(__file__).resolve().parents[1]/'tools/check_release.py'
    spec=importlib.util.spec_from_file_location('gate',path);gate=importlib.util.module_from_spec(spec);spec.loader.exec_module(gate)
    with pytest.raises(ValueError,match='unexpected'):gate.verify(file)
