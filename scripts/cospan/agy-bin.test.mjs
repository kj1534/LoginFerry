import assert from 'node:assert/strict';
import test from 'node:test';
import { Attempt, bridge, configure } from './agy-bin.mjs';

const id = '5fc074d6-cbbf-40a1-b303-f69c645e8d10';
const other = '0b05ed11-abae-4da9-a84a-d434d10a74ba';
const env = { ACCT_AGY_SLOT:'cloud', ACCT_AGY_FALLBACK:'consumer' };
const argv = ['--model','fixture','--output-format','stream-json','--print-timeout','8m','--add-dir','workspace','--mode','plan','--sandbox'];
const timeout = 'acct: AGY retry timed out after 180s. Stopped the process tree (exit 124).\n';
const quota = {code:429,status:'RESOURCE_EXHAUSTED'};
const diagnostic = 'AGY_ERROR: {"status":"RESOURCE_EXHAUSTED","error_code":429,"retryable":true}\n';
const init = conversation_id => JSON.stringify({event:'init',init:{conversation_id}})+'\n';
const error = (error,conversation_id=id) => JSON.stringify({event:'result',result:{status:'ERROR',error,conversation_id}})+'\n';

test('only Cospan arguments are replayable and retry supervision is opt-in', () => {
  assert.equal(configure(argv,env).seconds,undefined);
  assert.equal(configure(argv,{...env,ACCT_AGY_TIMEOUT_SECS:'5'}).seconds,'5');
  assert.equal(configure(argv,{...env,ACCT_AGY_TIMEOUT_SECS:'5',ACCT_AGY_RETRY_TIMEOUT_SECS:'7'}).seconds,'7');
  for (const extra of [['--prompt','test'],['-p','test'],['positional'],['-conversation',other],['--gemini_dir=x'],['--conversation','x'],['--conversation',id,'--conversation',other]]) {
    assert.throws(()=>configure([...argv,...extra],env));
  }
  for (const override of [{ACCT_AGY_SLOT:''},{ACCT_AGY_FALLBACK:'cloud'},{ACCT_AGY_TIMEOUT_SECS:'0'},{ACCT_AGY_EXECUTABLE:'script.cmd'}]) {
    assert.throws(()=>configure(argv,{...env,...override}));
  }
});

test('one valid ID and either an authenticated timeout signal or native quota failure',()=>{
  const attempt = new Attempt('stream-json');
  assert.equal(attempt.observe(init(id)),init(id));
  attempt.stderr=timeout;
  assert.equal(attempt.retryId(1),null);
  assert.equal(attempt.retryId(124),id);
  attempt.stderr=timeout.replace('retry ', '');
  assert.equal(attempt.retryId(124),null);
  attempt.stderr='';
  assert.equal(attempt.retryId(124),null);
  assert.equal(attempt.observe(error(quota)),'');
  assert.equal(attempt.retryId(1),id);
  assert.equal(attempt.retryId(143),null);
  const foreground = new Attempt('json');
  foreground.observe(JSON.stringify({status:'ERROR',conversation_id:id,error:'RESOURCE_EXHAUSTED (code 429)'}));
  assert.equal(foreground.retryId(1),id);
});

test('missing, conflicting or mixed conversation IDs fail closed',()=>{
  const attempt = new Attempt('stream-json');
  attempt.stderr=timeout;
  assert.equal(attempt.retryId(124),null);
  attempt.observe(init(id));
  attempt.observe(JSON.stringify({event:'step_update',step_update:{conversation_id:other}}));
  assert.equal(attempt.retryId(124),null);
  const mismatch = new Attempt('stream-json',id);
  mismatch.observe(error(quota,other));
  assert.equal(mismatch.retryId(1),null);
});

test('quoted errors, earlier retries, explicit refusal, success and plain 429 cannot switch slots',()=>{
  for (const failure of ['429','a request about code 429','previous status 429 RESOURCE_EXHAUSTED','403 PERMISSION_DENIED previous status 429 RESOURCE_EXHAUSTED',{...quota,retryable:false},{code:403,status:'PERMISSION_DENIED',message:'previous status 429 RESOURCE_EXHAUSTED'},{code:401}]) {
    const attempt = new Attempt('stream-json');
    attempt.stderr='machine_generate.go:598: RESOURCE_EXHAUSTED (code 429)\n'+timeout+diagnostic;
    attempt.observe(error(failure));
    assert.equal(attempt.retryId(1),null);
    assert.equal(attempt.retryId(124),null);
  }
  const success = new Attempt('stream-json',id);
  success.observe(JSON.stringify({event:'result',result:{status:'SUCCESS',response:'RESOURCE_EXHAUSTED (code 429)'}}));
  success.stderr=timeout;
  assert.equal(success.retryId(124),null);
  const plain = new Attempt('stream-json',id);
  plain.stderr='the answer quoted machine_generate.go:593: RESOURCE_EXHAUSTED (code 429)\n';
  assert.equal(plain.retryId(1),null);
});

test('Cospan native AGY_ERROR fixture is recognized, later diagnostics take precedence',()=>{
  const attempt = new Attempt('stream-json',id);
  attempt.observe(error('Quota exhausted in fake-agy'));
  attempt.stderr=diagnostic;
  assert.equal(attempt.retryId(1),id);
  for (const refusal of ['{"status":"PERMISSION_DENIED","error_code":403}','{"status":"RESOURCE_EXHAUSTED","error_code":429,"retryable":false}','{not json}']) {
    attempt.stderr=diagnostic+'AGY_ERROR: '+refusal+'\n';
    assert.equal(attempt.retryId(1),null);
  }
});

test('recovery, clean exit, a later 403 and quoted logs cannot revive a previous 429',()=>{
  const attempt = new Attempt('stream-json',id);
  attempt.stderr = diagnostic;
  assert.equal(attempt.retryId(0), null);
  attempt.observe(JSON.stringify({event:'step_update',step_update:{text:'progress'}}));
  assert.equal(attempt.retryId(1), null);
  attempt.stderr = diagnostic + 'I1214 21:53:09.449945     498 machine_generate.go:598] Run: attempt 1 failed (PERMISSION_DENIED (code 403))\n';
  assert.equal(attempt.retryId(1), null);
  attempt.stderr = 'machine_generate.go:598: a message quoting RESOURCE_EXHAUSTED (code 429)\n';
  assert.equal(attempt.retryId(1), null);
});

test('unconfirmed stops and failed rotation block handoff',()=>{
  for (const text of ['acct: could not persist AGY credentials. blocked','acct: recovery_required: Could not confirm AGY shutdown']) {
    const attempt = new Attempt('stream-json',id);
    attempt.stderr=timeout+text;
    assert.equal(attempt.retryId(124),null);
  }
});

test('one transfer only, no repeated prompt, preserve permissions and exact destination',async()=>{
  const events=[];
  const output=[];
  const code=await bridge(argv,configure(argv,{...env, ACCT_AGY_RETRY_TIMEOUT_SECS:'180'}),
    async (_cfg,slot,args,retry)=>{
      events.push([slot,args,retry]);
      return {code:retry?0:1,terminal:retry?'succeeded':'error',retryId:id};
    },
    async (_cfg,target,lookup)=>{
      assert.equal(target,id);
      assert.equal(lookup,false);
      return {slot:'destination-id'};
    },
    async text=>output.push(text));
  assert.equal(code,0);
  assert.deepEqual(events,[['cloud',argv,false],['destination-id',[...argv,'--conversation',id],true]]);
  assert.deepEqual(output,['succeeded']);
});

test('a previously migrated continue cannot fall back again',async()=>{
  const args=[...argv,'--conversation',id];
  let calls=0;
  const code=await bridge(args,configure(args,env),async(_cfg,slot,input,retry)=>{
    assert.equal(slot,'already-migrated');
    assert.equal(retry,false);
    assert.deepEqual(input,args);
    return {code:1,terminal:'last',retryId:id};
  },async(_cfg,target,lookup)=>{
    calls++;
    assert.equal(target,id);
    assert.equal(lookup,true);
    return {slot:'already-migrated',migrated:true};
  },async text=>assert.equal(text,'last'));
  assert.equal(code,1);
  assert.equal(calls,1);
});

test('busy destination preserves the error and never invokes a second writer',async()=>{
  let calls=0;
  const output=[];
  await assert.rejects(bridge(argv,configure(argv,{...env, ACCT_AGY_RETRY_TIMEOUT_SECS:'180'}),async ()=>{
    calls++; return {code:124,terminal:'ended',retryId:id};
  },async()=>{ throw new Error('destination busy'); },async text=>output.push(text)),/destination busy/);
  assert.equal(calls,1);
  assert.deepEqual(output,['ended']);
});

test('a configured backup slot alone cannot enable automatic handoff', async () => {
  const result = await bridge(argv, configure(argv, env),
    async () => ({code:1, terminal:'native failure', retryId:id}),
    async () => assert.fail('handoff is disabled'),
    async text => assert.equal(text, 'native failure'));
  assert.equal(result, 1);
});
