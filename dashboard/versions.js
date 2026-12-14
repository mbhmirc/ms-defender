  // Each component has a separate update lifecycle. Legacy reports call
  // AMProductVersion "DefenderEngine". The core engine has its own field.
  function defenderVersions(report) {
    const m=report.ReportMetadata,status=report.Endpoint?.Status;
    const info={State:'Unrecorded',Paired:false,Clock:'Unrecorded',StartMs:null,EndMs:null,Rows:[]};
    if(m.Redacted) return info;
    const fields=[
      ['Platform','DefenderEngine','AMProductVersion'],
      ['Engine','DefenderCoreEngine','AMEngineVersion'],
      ['Intelligence','SignatureVersion','AntivirusSignatureVersion']
    ];
    const has=(o,k)=>o!=null&&Object.hasOwn(o,k);
    const version=v=>typeof v==='string'&&/^(?:0|[1-9][0-9]{0,8})(?:\.(?:0|[1-9][0-9]{0,8})){3}$/.test(v)?v:null;
    const paired=['VersionCheck','VersionStartUnixMs','VersionEndUnixMs'].some(k=>has(m,k))||fields.some(([,k])=>has(m,k+'End'));
    if(!paired&&!fields.some(([,k,s])=>has(m,k)||has(status,s))) return info;
    info.Paired=paired;
    if(paired) {
      const ms=x=>Number.isSafeInteger(x)&&x>0&&x<=253402300799999;
      if(ms(m.VersionStartUnixMs)) info.StartMs=m.VersionStartUnixMs;
      if(ms(m.VersionEndUnixMs)) info.EndMs=m.VersionEndUnixMs;
      const at=m.RecordingStartUnixMs,duration=m.RecordDuration;
      info.Clock=m.VersionCheck===1&&info.StartMs&&info.EndMs>info.StartMs&&ms(at)&&
        Number.isFinite(duration)&&duration>0&&duration<=253402300799&&info.StartMs<=at&&
        info.EndMs>=at+Math.floor(1000*duration)?'Covered':'Incomplete';
    }
    const {StartMs,EndMs,Clock}=info;
    info.Rows=fields.map(([Component,k,s])=>{
      const fromEndpoint=!has(m,k)&&!paired;
      const StatusValue=version(status?.[s]);
      const Start=fromEndpoint?StatusValue:version(m[k]),End=version(m[k+'End']);
      const State=Start&&StatusValue&&Start!==StatusValue?'Conflict':!Start||(paired&&!End)?'Missing':
        !paired?'Snapshot':Start===End?'Stable':'Changed';
      return {Component,Start,End,State,Source:fromEndpoint?'Endpoint status':'Report metadata',StatusValue,Clock,StartMs,EndMs};
    });
    info.State=!paired?'Snapshot':info.Rows.some(r=>r.State==='Changed')?'Changed':
      Clock==='Covered'&&info.Rows.every(r=>r.State==='Stable')?'Stable':'Incomplete';
    return info;
  }

  function compareDefenderVersions(a,b) {
    const x=defenderVersions(a),y=defenderVersions(b);
    const diff=(p,q)=>p&&q?p!==q:null;
    const Rows=(x.Rows.length?x.Rows:y.Rows).map(({Component},i)=>{
      const left=x.Rows[i],right=y.Rows[i];
      const BaselineStart=left?.Start??null,BaselineEnd=left?.End??null,CurrentStart=right?.Start??null,CurrentEnd=right?.End??null;
      return {Component,BaselineStart,BaselineEnd,CurrentStart,CurrentEnd,StartDifference:diff(BaselineStart,CurrentStart),
        WithinBaseline:diff(BaselineStart,BaselineEnd),BetweenRuns:diff(BaselineEnd,CurrentStart),WithinCurrent:diff(CurrentStart,CurrentEnd)};
    });
    const State=!Rows.length?'Unrecorded':Rows.some(r=>r.StartDifference||r.WithinBaseline||r.BetweenRuns||r.WithinCurrent)?'Changed':
      x.State==='Stable'&&y.State==='Stable'?'Matched':'Incomplete';
    const Issue=State==='Changed'?'Defender component versions changed within or between runs.':
      State==='Incomplete'?'Need complete Defender version observations around both runs.':null;
    return {State,Baseline:x.State,Current:y.State,Rows,Issue};
  }

  function showDefenderVersions(report) {
    const result=defenderVersions(report);
    if(!result.Rows.length) return;
    const stamp=value=>value==null?'—':new Date(value).toISOString();
    if(result.State==='Changed') main.append(notice('A Defender component changed between the two observations. Repeat under stable conditions before interpreting timing differences.'));
    if(result.State==='Incomplete') main.append(notice('The observations do not cover the full window or have missing or conflicting data.'));
    main.append(grid('Defender version observations',result.Rows,[
      col('Component','Component'),col('First reading','Start'),col('Last reading','End'),col('Result','State'),
      col('Source','Source'),col('Endpoint value','StatusValue'),col('Coverage','Clock'),
      col('First check','StartMs',stamp,true,'','First check (Unix ms)'),col('Last check','EndMs',stamp,true,'','Last check (Unix ms)')
    ],{sub:result.State==='Snapshot'?'A single observation cannot establish stability.':
      'Readings at the boundaries cannot rule out a temporary change between checks.'}));
  }

  function showVersionComparison(a,b) {
    if(a.ReportMetadata.Redacted||b.ReportMetadata.Redacted) return;
    const pair=compareDefenderVersions(a,b);
    if(!pair.Rows.length) {
      if(a.WorkloadMeasurement||b.WorkloadMeasurement) main.append(hint('Defender versions were unrecorded in both inputs. Version stability could not be assessed.'));
      return;
    }
    const changed=v=>v==null?'—':v?'Changed':'Same';
    main.append(grid('Defender version comparison',pair.Rows,[
      col('Component','Component'),col('Baseline start','BaselineStart'),col('Baseline end','BaselineEnd'),
      col('Current start','CurrentStart'),col('Current end','CurrentEnd'),col('During baseline','WithinBaseline',changed),
      col('Between runs','BetweenRuns',changed),col('During current','WithinCurrent',changed),col('First readings','StartDifference',changed)
    ],{sub:'Version check · '+pair.State+' · Baseline '+pair.Baseline.toLowerCase()+' · Current '+pair.Current.toLowerCase()+'. Compare observations in the selected order.'}));
  }
