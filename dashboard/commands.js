  function validCommandHistory(h,report) {
    const {Sources:s,Attempts:a,Signals:m}=h,summary=report.CABIntelligence.MpCmdRunLogs;
    if(!validLogSources(s,250000,1000000,/^(?:[^\\/]+\/)*MpCmdRun(?:-[\p{L}\p{Mn}\p{Nd}\p{Pc}-]+)?\.log(?:\.bak)?$/iu)||
        !validSourceMembers(s,report)||a.length>50000||m.length>50000||!summary||!Array.isArray(summary.Operations)) return false;
    const commands=new Map(Object.entries({
      "Scan": "Scan",
      "SignatureUpdate": "Intelligence update",
      "GetFiles": "Support collection",
      "GetFilesDiagTrack": "Support collection",
      "ValidateMapsConnection": "Cloud connectivity check",
      "CheckExclusion": "Exclusion check",
      "WdEnable": "Antivirus service request",
      "WdDisable": "Antivirus service request",
      "Trace": "Trace request",
      "GetDeviceTicket": "Device ticket",
      "SignaturesUpdateService": "Intelligence service",
      "IdleTask": "Idle task",
      "DownloadAiModels": "Model download",
      "RegisterWmiSchema": "WMI registration",
      "RestartService": "Antivirus service request",
      "PerformanceReport": "Performance report",
      "EnableService": "Antivirus service request",
      "SampleHeaderService": "Sample header",
      "RemoveDefinitions": "RemoveDefinitions",
      "AddDynamicSignature": "AddDynamicSignature",
      "RemoveDynamicSignature": "RemoveDynamicSignature",
      "ResetPlatform": "ResetPlatform",
      "RevertPlatform": "RevertPlatform",
      "Restore": "Restore",
      "TrustCheck": "TrustCheck",
      "GetEngineVersion": "GetEngineVersion",
      "DisplayEppStatus": "DisplayEppStatus",
      "ValidateService": "ValidateService",
      "TPMManagement": "TPMManagement",
      "GetNetworkProtectionStatus": "GetNetworkProtectionStatus",
      "CaptureNetworkTrace": "Trace request",
      "ListAllDynamicSignatures": "ListAllDynamicSignatures",
      "CheckPlatform": "CheckPlatform",
      "CheckFile": "CheckFile",
      "HeapSnapshot": "HeapSnapshot",
      "DeviceControl": "DeviceControl",
      "DownloadFile": "DownloadFile",
      "ListAllDynamicSignaturesBySource": "ListAllDynamicSignaturesBySource",
      "Other": "Other"
    }));
    const flags=new Set(["AccessKey","ScheduleJob","RestrictPrivileges","UnmanagedUpdate","TaskName","ScanTrigger","DailyScan","Reinvoke","ISU","Root","RecordingPath","TopScans","TopProcesses","TopScansPerProcess","TopFiles","TopScansPerFile","TopExtensions","TopScansPerExtension","TopProcessesPerFile","TopFilesPerPath","TopPaths","Overview","HttpDownload","HighPriority","File","ScanType","Path","BootSectorScan","DisableRemediation","TraceLevel","WPR","Seconds","SupportLogLocation","NoWindowsUpdate","UNC","Timeout","CpuThrottling","ReturnHR","Name","All","ListAll","DynamicSignatures","Cancel","Raw","DisableCpuThrottle"]);
    const int=v=>Number.isSafeInteger(v)&&v>=0;
    const stamp=value=>{
      if(value===null) return null;
      if(typeof value!=='string'||value.startsWith('0000')||!/^[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}Z?$/.test(value)) return NaN;
      const t=value.replace(' ','T').replace(/Z?$/,'Z'),ms=Date.parse(t);
      return Number.isFinite(ms)&&new Date(ms).toISOString().replace('.000Z','Z')===t?ms:NaN;
    };
    const tally={Commands:a.length,Ended:0,WithMarkers:0,FailureEventCount:0,UnscopedMarkers:0},groups=new Map();
    const seen=s.map(()=>({blocks:[],line:0,first:0,warnings:0,pos:0}));
    const expected=[];
    for(let i=0;i<a.length;i++){
      const x=a[i],n=x.SourceId-1,y=seen[n];
      if(!int(x.SourceId)||!y||x.Id!==i+1||!['HeaderLine','LastLine','DetailLines','ErrorLines','WarningLines','UnknownOptions'].every(k=>int(x[k]))||
          !['Damaged','ReturnConflict','RepeatedStart'].every(k=>typeof x[k]==='boolean')||
          x.HeaderLine<=(y.blocks.at(-1)?.LastLine||0)||x.LastLine<x.HeaderLine||x.LastLine>s[n].Lines||
          x.DetailLines>x.LastLine-x.HeaderLine-Number(x.StartLine!==null)-Number(x.RepeatedStart)-Number(x.EndLine!==null&&x.End===null)||
          x.EndLine!==null&&(x.EndLine!==x.LastLine||x.EndLine<=x.HeaderLine)||
          x.StartLine!==null&&(!int(x.StartLine)||x.StartLine<=x.HeaderLine||x.StartLine>=(x.EndLine??x.LastLine+1))||
          x.RepeatedStart&&(!x.StartLine||x.StartLine+1>=(x.EndLine??x.LastLine+1))||!commands.has(x.Command)||commands.get(x.Command)!==x.Operation||x.UnknownOptions>4096||
          x.Command==='Other'&&(x.Options!==null||x.UnknownOptions)) return false;
      if(x.Options!==null){
        if(typeof x.Options!=='string'||x.Options.length>252) return false;
        const keys=x.Options.split(', ');
        if(keys.length>14||new Set(keys).size!==keys.length||keys.some(k=>!flags.has(k))) return false;
      }
      const t=stamp(x.Start),u=stamp(x.End);
      if(Number.isNaN(t)||Number.isNaN(u)||t!==null&&!x.StartLine||u!==null&&!x.EndLine) return false;
      const clock=x.RepeatedStart?'Conflict':(!x.StartLine||!x.EndLine)?'Missing':(t===null||u===null)?'Invalid':
        x.Start.endsWith('Z')!==x.End.endsWith('Z')?'Mixed':t>u?'Reversed':x.Start.endsWith('Z')?'UTC':'Local';
      if(clock!==x.Clock||x.Seconds!==(['UTC','Local'].includes(clock)?(u-t)/1000:null)) return false;
      y.blocks.push(x);
      const key=x.SourceId+'|'+x.Operation;
      if(!groups.has(key)) groups.set(key,{SourceFile:s[n].File,SourceHash:s[n].Sha256,Operation:x.Operation,Copy:s[n].Copy==='Current'?'Primary':'Backup',
        FirstLine:x.HeaderLine,FirstMarker:null,Limited:['Sampled','Failed'].includes(s[n].Status)||s[n].Malformed+s[n].LongLines>0,
        Ended:0,WithMarkers:0,Commands:0,FailureLines:0});
      const g=groups.get(key);
      g.Commands++;g.LastLine=x.HeaderLine;
      if(x.EndLine){g.Ended++;tally.Ended++;}
      if(x.ErrorLines){g.WithMarkers++;tally.WithMarkers++;}
      expected.push({g,details:0,afterStart:0,ErrorLines:0,WarningLines:0,FirstCode:null,ReturnCode:null,ReturnConflict:false});
    }
    for(const z of m){
      const n=z.SourceId-1,y=seen[n];
      if(!int(z.SourceId)||!y||!int(z.Line)||z.Line<=y.line||z.Line>s[n].Lines||typeof z.ReturnValue!=='boolean'||
          !['Return','Warning','Error'].includes(z.Level)||z.Level==='Return'&&!z.ReturnValue||
          z.Code!==null&&(typeof z.Code!=='string'||!/^0x[0-9A-F]{8}$/.test(z.Code))||
          (z.ReturnValue?(!z.Code||z.Level!==(/^0x[89A-F]/.test(z.Code)?'Error':'Return')):
            z.Code!==null&&(z.Level!=='Error'||!/^0x[89A-F]/.test(z.Code)))) return false;
      y.line=z.Line;
      if(z.Level!=='Return'){y.warnings++;y.first||=z.Line;}
      if(z.Level==='Error') tally.FailureEventCount++;
      while(y.pos<y.blocks.length&&y.blocks[y.pos].LastLine<z.Line)y.pos++;
      const x=y.blocks[y.pos];
      if(!x||x.HeaderLine>z.Line){
        if(z.AttemptId!==null) return false;
        if(z.Level==='Error')tally.UnscopedMarkers++;
        continue;
      }
      if(z.AttemptId!==x.Id||z.Line<=x.HeaderLine||z.Line===x.StartLine) return false;
      const v=expected[x.Id-1];
      if(++v.details>x.DetailLines||z.Line===x.EndLine&&x.End===null) return false;
      if(x.RepeatedStart&&z.Line>x.StartLine&&z.Line!==x.EndLine&&++v.afterStart>=(x.EndLine??x.LastLine+1)-x.StartLine-1) return false;
      if(z.ReturnValue&&!v.ReturnConflict){
        if(v.ReturnCode&&v.ReturnCode!==z.Code){v.ReturnCode=null;v.ReturnConflict=true;}
        else v.ReturnCode=z.Code;
      }
      if(z.Level==='Error'){v.ErrorLines++;v.FirstCode??=z.Code;v.g.FailureLines++;v.g.FirstMarker??=z.Line;}
      if(z.Level==='Warning')v.WarningLines++;
    }
    if(!s.every((x,i)=>x.Attempts===seen[i].blocks.length&&x.WarningLines===seen[i].warnings&&x.FirstWarning===seen[i].first&&!x.ContextOmitted))return false;
    if(!a.every((x,i)=>['ErrorLines','WarningLines','FirstCode','ReturnCode','ReturnConflict'].every(k=>x[k]===expected[i][k])&&
        x.Level===(x.ErrorLines?'Error':x.WarningLines?'Warning':'Information')))return false;
    return Object.keys(tally).every(k=>tally[k]===summary[k])&&groups.size===summary.Operations.length&&
      [...groups.values()].every((g,i)=>Object.keys(g).every(k=>summary.Operations[i]?.[k]===g[k]));
  }
  // This picker is deliberately separate from JSON import. It reads a file
  // chosen for one record and never persists or exports the selected bytes.
  function commandSource(x,s,service=false) {
    const file=el('input'),status=el('div','muted'),preview=el('pre','');
    const registry=service==='registry';
    file.type='file';file.accept=registry?'.bak,.txt':'.bak,.log';
    file.setAttribute('aria-label',registry?'Choose matching registry export':service?'Choose matching service log':'Choose matching command log');
    status.setAttribute('aria-live','polite');
    let revision=0;
    file.onchange=async()=>{
      const item=file.files?.[0],ticket=++revision;
      file.value=''; preview.textContent='';status.textContent='';
      if(!item) return;
      if(item.size>64*1024*1024){status.textContent='Choose a log of 64 MiB or less.';return;}
      if(!s.Verified||!globalThis.crypto?.subtle){status.textContent='Source verification is unavailable.';return;}
      try {
        const bytes=new Uint8Array(await item.arrayBuffer());
        const digest=Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',bytes)),b=>b.toString(16).padStart(2,'0')).join('').toUpperCase();
        if(ticket!==revision||!file.isConnected) return;
        if(digest!==s.Sha256){status.textContent='Digest mismatch. Choose the exact source member.';return;}
        let encoding='utf-8';
        if(bytes[0]===255&&bytes[1]===254) encoding='utf-16le';
        else if(bytes[0]===254&&bytes[1]===255) encoding='utf-16be';
        else if(!(bytes[0]===239&&bytes[1]===187&&bytes[2]===191)){
          const pairs=Math.min(Math.floor(bytes.length/2),512);
          let odd=0,even=0;
          for(let i=0;i<pairs;i++){
            if(!bytes[i*2]) even++;
            if(!bytes[i*2+1]) odd++;
          }
          if(pairs>=4&&odd>=.6*pairs&&even<=.1*pairs) encoding='utf-16le';
          if(pairs>=4&&even>=.6*pairs&&odd<=.1*pairs) encoding='utf-16be';
        }
        // The index keeps records read before a decode error. Show that text and mark damaged lines.
        const body=new TextDecoder(encoding).decode(bytes);
        let line=0,output='',offset=0,marked=0;
        const sep=/\r\n|[\r\n]/g;
        while(offset<body.length&&line<x.LastLine){
          if(line-x.HeaderLine+1>=1000||output.length>=128*1024) break;
          const end=sep.exec(body);
          const start=offset;
          offset=end?sep.lastIndex:body.length;
          if(++line<x.HeaderLine) continue;
          const plain=body.slice(start,Math.min(end?end.index:body.length,start+8193));
          if(registry){
            const m=plain.match(/^\s*(?:\[[^\]]+\]\s+)?(.+?)\s+\[(REG_DWORD|REG_QWORD)\]\s*:\s*([0-9]{1,20}|0x[0-9a-f]{1,16})(?:\s*(\(0x[0-9a-f]{1,16}\)))?\s*$/i);
            const r=x.Registry;
            if(!m||m[1].trim()!==r.Name||m[2].toUpperCase()!==r.Type||String(BigInt(m[3]))!==r.Value||
                m[4]&&String(BigInt(m[4].slice(1,-1)))!==r.Value)throw Error();
            output+=line+'    '+r.Name+' ['+r.Type+'] : '+m[3]+(m[4]?' '+m[4]:'')+'\n';
            continue;
          }
          const hidden=!service&&line===x.HeaderLine||plain.length>8192||
            service&&/command line|lowfi:|threat:|quarantine|\u0000/i.test(plain)||/command line:|accesskey|password|credential|bearer|privatekey|secret|token/i.test(plain);
          if(!service&&line===x.HeaderLine&&!/^\s*MpCmdRun:\s*Command Line:/i.test(plain)) throw Error();
          const damaged=!hidden&&plain.includes('\ufffd');
          if(damaged) marked++;
          output+=line+'    '+(hidden?'[line withheld]':(damaged?'[U+FFFD] ':'')+plain)+'\n';
        }
        status.textContent='Source digest matches. '+(line<x.LastLine?'Showing a limited excerpt. ':'')+
          (marked?'Lines marked [U+FFFD] contain text that could not be decoded. ':'')+
          'The excerpt can contain sensitive paths and other details. Close this panel to discard it.';
        preview.textContent=output;
      } catch {
        if(ticket===revision) status.textContent='The file could not be verified and decoded.';
      }
    };
    dialog.addEventListener('close',()=>{revision++;preview.textContent='';file.value='';},{once:true});
    if(registry)return group('Verify the original number',hint('Choose the exact local export to check its digest, setting and numeric notation. Only this number is shown.'),file,status,preview);
    return group('Inspect the original lines',hint('Choose the exact local source to inspect this block. Commands and selected sensitive lines are withheld. Other text stays private to this panel.'),
      file,status,preview);
  }
  function showCommandHistory(r){
    const c=r.CABIntelligence,data=c.CommandHistory,summary=c.MpCmdRunLogs;
    const sources=arr(data.Sources),runs=arr(data.Attempts),signals=arr(data.Signals);
    const files=new Map(sources.map(s=>[s.Id,s])),blocks=new Map(runs.map(a=>[a.Id,a]));
    const count=f=>runs.filter(f).length;
    const unmatched=count(x=>x.EndLine==null),failed=count(x=>x.Level==='Error');
    const damaged=count(x=>x.Damaged),timed=count(x=>x.Seconds!=null);
    const limited=sources.filter(x=>['Failed','Sampled'].includes(x.Status)).length;
    const route=x=>files.get(x.SourceId)||{};
    const state=x=>x.Damaged?'Damaged':x.EndLine?'End recorded':'No end';
    const result=x=>x.ReturnConflict?'Conflict':!x.ReturnCode?'No return':/^0x[89A-F]/.test(x.ReturnCode)?'Failure code':'Other return';
    main.append(el('div','metrics',
      kpi('Commands',fmt(runs.length),fmt(sources.length)+' logs including copies','commands'),
      kpi('Error markers',fmt(failed),fmt(summary.FailureEventCount)+' error lines · '+fmt(summary.UnscopedMarkers)+' outside commands','alert',failed?'warn':''),
      kpi('Recorded time spans',fmt(timed),fmt(runs.length-timed)+' unavailable','clock'),
      kpi('No end marker',fmt(unmatched),fmt(damaged)+' blocks with damaged input','events',unmatched||damaged?'warn':'')));
    if(limited) main.append(notice(fmt(limited)+' logs were limited or unreadable. Check the source table for coverage.'));
    main.append(notice('Local times use the source clock. Durations across clock changes can be unreliable. Neither an end marker nor an information label proves a successful operation.','info'));
    const inspect=x=>{
      const s=route(x);
      detail(text(x.Command)+' · #'+x.Id,
        group('Recorded command',descriptions([['Operation',x.Operation],['Severity',x.Level],['Option names',x.Options],
          ['Unlisted switches',x.UnknownOptions],['First error code',x.FirstCode],['Return code',x.ReturnCode],['Return evidence',result(x)],
          ['Error lines',x.ErrorLines],['Warning lines',x.WarningLines],['Detail lines',x.DetailLines]])),
        group('Timing',descriptions([['Start',x.Start],['End',x.End],['Clock',x.Clock],['Seconds',x.Seconds],['Repeated start',x.RepeatedStart]])),
        group('Source evidence',descriptions([['Member',s.File],['Source SHA-256',s.Sha256],['Status',state(x)],['Header line',x.HeaderLine],
          ['Start line',x.StartLine],['End line',x.EndLine],['Last line',x.LastLine]])),commandSource(x,s));
    };
    main.append(grid('Recorded commands',runs,[
      numCol('ID','Id'),openCol('Command','Command',inspect),col('Level','Level'),col('Start','Start'),col('End','End'),col('Clock','Clock'),
      numCol('Seconds','Seconds'),col('Return code','ReturnCode'),col('Return evidence',result),col('First error','FirstCode'),
      numCol('Errors','ErrorLines'),numCol('Warnings','WarningLines'),col('Status',state),col('Operation','Operation'),col('Option names','Options',null,false,'path'),
      numCol('Unlisted','UnknownOptions'),numCol('Details','DetailLines'),numCol('Source','SourceId'),numCol('Header','HeaderLine'),numCol('Last line','LastLine')],
      {sort:3,size:12,filters:[['Command type',x=>x.Command],['Command severity',x=>x.Level],['Clock interpretation',x=>x.Clock],
        ['Return evidence',result],['Command status',state],['Log copy',x=>route(x).Copy]],
        sub:'Select a command for source lines and timing. Only recognised switch names are saved. Different log files may overlap.'}),
      grid('Command signals',signals,[col('Command ID','AttemptId',id=>blocks.has(id)?button('#'+id,()=>inspect(blocks.get(id)),'link'):'—',true),
        col('Command',x=>blocks.get(x.AttemptId)?.Command),col('Level','Level'),col('Code','Code'),col('Return',x=>x.ReturnValue?'Yes':'No'),
        numCol('Source','SourceId'),numCol('Line','Line')],
        {size:8,filters:[['Signal level',x=>x.Level],['Signal assignment',x=>x.AttemptId?'In command':'Outside command']],
          sub:'Error, warning and explicit return lines. Repeated errors within a block count once in the command total.'}),
      grid('Command log sources',sources,[numCol('Source','Id'),col('File','File'),col('Copy','Copy'),col('Status','Status'),col('Limit','Limit'),
        numCol('Lines','Lines'),numCol('Commands','Attempts'),numCol('Long','LongLines'),numCol('Damaged','Malformed'),numCol('Outside','Ignored'),
        numCol('Warning or error','WarningLines'),numCol('Duplicate of','DuplicateOf'),col('SHA-256','Sha256',null,false,'path')],
        {sub:'Byte-identical copies contribute once. The digest covers the complete source file.'}));
  }
