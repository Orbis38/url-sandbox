"""Browser-executed polling tests on isolated services."""
import json
import os

import pytest

from assessment_helpers import ROOT
from test_local_security import chromium_dom

pytestmark = [pytest.mark.local_network, pytest.mark.skipif(
    os.environ.get('RUN_LOCAL_SECURITY_TESTS') != '1', reason='Opt-in local TLS/browser tests')]


def test_polling_javascript_avoids_overlap_hidden_requests_and_duplicate_logs(tmp_path):
    queue = (ROOT / 'website/static/queue.js').read_text()
    logs = (ROOT / 'website/static/activelogs.js').read_text()
    script = r'''
    function check(ok, message) { if (!ok) throw new Error(message); }
    function run(source, isLogs) {
      var timers=[], calls=[], callbacks=[], value='', hidden=false;
      var box={0:{scrollHeight:1}, val:function(v){if(arguments.length)value=v;return value;},
               scrollTop:function(){}, height:function(){return 1;}, text:function(){}, html:function(){}};
      var $=function(selector){return selector===document?{ready:function(cb){callbacks.push(cb);}}:box;};
      $.ajaxSetup=function(){};
      $.ajax=function(options){calls.push(options);};
      var schedule=function(cb, delay){timers.push({callback:cb,delay:delay});};
      Object.defineProperty(document,'hidden',{configurable:true,get:function(){return hidden;}});
      new Function('$','csrf_token','setTimeout',source)($,'csrf',schedule);
      callbacks[0]();
      if(!isLogs)timers.shift().callback();
      check(calls.length===1,'initial request');
      check(timers.length===0,'in-flight request must not schedule overlapping polls');
      if(isLogs)calls[0].success({id:'cursor',logs:'line1',reset:true,has_more:false});
      else calls[0].success({kpis:{running:1,queued:0,total:1,completed:0},tasks:[]});
      calls[0].complete();
      check(timers[0].delay===(isLogs?1000:2000),'active delay');
      hidden=true;
      timers.shift().callback();
      check(calls.length===1 && timers[0].delay===5000,'hidden page must not request');
      hidden=false;
      timers.shift().callback();
      if(isLogs)calls[1].success({id:'cursor',logs:'',reset:false,has_more:false});
      else calls[1].success({kpis:{running:0,queued:0,total:0,completed:0},tasks:[]});
      calls[1].complete();
      check(timers[0].delay===(isLogs?3000:5000),'idle delay');
      if(isLogs) {
        check(value==='line1','unchanged logs must not be duplicated');
        timers.shift().callback();
        calls[2].success({id:'newcursor',logs:'line2',reset:false,has_more:false});
        calls[2].complete();
        check(value==='line1\nline2','append only delta');
      }
    }
    '''
    html = '<html><body><script>' + script + '\ntry { run(' + json.dumps(queue) + ',false); run(' + json.dumps(logs) + ",true); document.body.textContent='POLLING_PASS'; } catch(e) { document.body.textContent='FAIL '+e.message; }</script></body></html>"
    page = tmp_path / 'polling.html'
    page.write_text(html)
    dom = chromium_dom(page.as_uri(), tmp_path / 'chrome-profile')
    assert '<body>POLLING_PASS</body>' in dom
