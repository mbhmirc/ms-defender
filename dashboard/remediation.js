  // A reloaded review includes both observations and derived counts. Verify
  // the arithmetic, dates and links we can reconstruct from the retained data.
  // Source hashes establish identity only when compared with the local files.
  const reviewStates=['Newly observed','Continuing','Reappeared','Later activity','No follow-up'];
  const reviewDate=s=>{
    if(typeof s!=='string'||!/^[1-9]\d{3}-\d\d-\d\d$/.test(s)) return NaN;
    const day=Date.parse(s+'T00:00:00Z');
    return Number.isFinite(day)&&new Date(day).toISOString().slice(0,10)===s?day/86400000:NaN;
  };
  const reviewKey=d=>JSON.stringify([d.Identity,d.DeviceId]);
  const reviewApp=d=>JSON.stringify([d.Identity,d.DeviceId,d.Vendor,d.Software,d.Version]);
  function reviewSupport(row,to) {
    const key=(row.SupportStatus||'').replace(/[ _-]/g,'').toLowerCase();
    const ended=['eosversion','eossoftware','unsupported','endofsupport','endsupport','outofsupport','endoflife'].includes(key);
    const near=['upcomingeosversion','upcomingeossoftware','upcomingeos'].includes(key);
    if(row.SupportEnd) {
      if((ended&&row.SupportEnd>to)||(near&&row.SupportEnd<=to))return 'Conflict';
      return row.SupportEnd<=to?'Ended':'Upcoming';
    }
    return ended?'Ended':near?'Upcoming':'Unknown';
  }
  function reviewOrder(a,b) {
    const rank=x=>['Unknown','Low','Medium','High','Critical'].indexOf(x);
    const order=(x,y)=>(x??'')<(y??'')?-1:(x??'')>(y??'')?1:0;
    return b.AtComparison-a.AtComparison||(b.Known===true)-(a.Known===true)||
      (b.ExploitReported===true)-(a.ExploitReported===true)||rank(b.Severity)-rank(a.Severity)||
      (b.Support==='Ended')-(a.Support==='Ended')||order(a.First,b.First)||order(a.DeviceId,b.DeviceId)||
      order(a.Identity,b.Identity)||order(a.CVE,b.CVE)||order(a.Vendor,b.Vendor)||
      order(a.Software,b.Software)||order(a.Version,b.Version);
  }
  function savedHuntingTable(inputs) {
    const rows=inputs.map((f,i)=>({...f,number:i+1})).filter(f=>f.Kind==='Hunting');
    if(!rows.length)return null;
    const inspect=f=>detail('Saved input #'+f.number,
      group('Inventory rows',descriptions([
        ['Inventory rows',fmt(f.InventoryRows)],['Applied to assessed software',fmt(f.SoftwareRows)],
        ['Applied without an observation date',fmt(f.UndatedInventory)],['No assessment match',fmt(f.UnmatchedInventory)],
        ['Ambiguous identity',fmt(f.AmbiguousInventory)],['No support fields',fmt(f.EmptyInventory)],
        ['Later observations',fmt(f.LaterInventory)]
      ])),
      group('Coverage only',descriptions([
        ['Advisory rows',fmt(f.AdvisoryRows)],['Matching assessments',fmt(f.MatchedAdvisories)],
        ['Later advisory dates',fmt(f.LaterAdvisories)],['Device-user rows',fmt(f.DeviceUserRows)],
        ['Matching assessed devices',fmt(f.MatchedDeviceRows)],['Later device rows',fmt(f.LaterDeviceRows)]
      ])),
      group('Source',descriptions([['Container',f.Layout],['Total rows',fmt(f.Rows)],['SHA-256',f.Sha256]])),
      hint('Matches count rows, including duplicates. An undated inventory row cannot establish when a device was last active.'));
    return grid('Saved hunting coverage',rows,[
      openCol('Input',f=>'#'+f.number,inspect),col('Container','Layout'),numCol('Rows','Rows'),
      numCol('Inventory','InventoryRows'),numCol('Applied','SoftwareRows'),numCol('Undated applied','UndatedInventory'),
      numCol('Unmatched','UnmatchedInventory'),numCol('Ambiguous','AmbiguousInventory'),numCol('No support fields','EmptyInventory'),
      numCol('Later inventory','LaterInventory'),numCol('Advisories','AdvisoryRows'),
      numCol('Matched advisories','MatchedAdvisories'),numCol('Later advisories','LaterAdvisories'),
      numCol('Device-user rows','DeviceUserRows'),numCol('Matched device rows','MatchedDeviceRows'),
      numCol('Later device rows','LaterDeviceRows'),col('SHA-256','Sha256')
    ],{sub:'Inventory matches the assessed device ID, vendor, product and version. Advisory and device-user rows count toward coverage only. Account names and descriptions are omitted.'});
  }

  function validRemediation(report) {
    try {
      const r=report.Remediation, s=r.Summary;
      const test=ok=>{if(!ok)throw Error('Review field');};
      const count=(n,max=2000000)=>Number.isSafeInteger(n)&&n>=0&&n<=max;
      const check=(o,fields)=>fields.split(' ').forEach(f=>test(count(o[f])));
      const day=v=>Number.isFinite(reviewDate(v)),optional=x=>x===null||day(x);
      const flag=x=>typeof x==='boolean', tri=x=>x===null||flag(x);
      const score=x=>x===null||(Number.isFinite(x)&&x>=0&&x<=1);
      const string=(v,n=512)=>typeof v==='string'&&v.length>0&&v.length<=n&&!/[\u0000-\u001f\u007f-\u009f]/.test(v);
      const label=(v,n)=>v===null||string(v,n);
      const from=reviewDate(r.Baseline),to=reviewDate(r.AsOf);
      test(report.ReportMetadata.Kind==='Remediation'&&!report.ReportMetadata.Redacted&&report.ReportMetadata.SchemaVersion===3);
      test(to>from&&to-from<=3660&&count(r.InactivityDays,365)&&count(r.DetailLimit,50000)&&count(r.DetailMiB,48)&&r.DetailMiB>0);
      test(r.Days.length===to-from+1&&r.Inputs.length>0&&r.Inputs.length<=258);
      check(s,'AssessmentRows MachineRows SoftwareRows FutureRows FutureMachines FutureSoftware SpanningRows Devices NameOnlyDevices Machines MachinesWithoutAssessments UnmatchedDevices DeviceConflicts Installations EndedInstallations InventoryConflicts DistinctFindings Tracked OutsideEndpoints Omitted OmittedDevices OmittedInstallations OmittedActions Baseline Comparison BaselineDevices ComparisonDevices BaselineOnlyDevices ComparisonOnlyDevices NewlyObserved Continuing Reappeared LaterActivity NoFollowUp BaselineObservations ComparisonObservations Carried Spanning Known ExploitReported Ended Critical High Conflicts Actions Priorities');
      test(flag(s.SizeLimited)&&count(s.DecodedBytes,2147483648)&&s.DecodedBytes>0);
      for(const [name,total,omitted] of [['Findings',s.Tracked,s.Omitted],['Devices',s.Devices,s.OmittedDevices],
        ['Inventory',s.Installations,s.OmittedInstallations],['Actions',s.Actions,s.OmittedActions]]) {
        test(r[name].length+omitted===total&&r[name].length<=r.DetailLimit&&
          (s.SizeLimited||r[name].length===Math.min(r.DetailLimit,total)));
      }
      test(s.Baseline===s.Continuing+s.LaterActivity+s.NoFollowUp&&s.Comparison===s.Continuing+s.NewlyObserved+s.Reappeared&&
        s.Tracked===s.Baseline+s.Comparison-s.Continuing&&s.Tracked+s.OutsideEndpoints===s.DistinctFindings&&
        s.DistinctFindings<=s.AssessmentRows-s.FutureRows&&s.Installations<=s.SoftwareRows-s.FutureSoftware&&
        s.Machines<=s.MachineRows-s.FutureMachines&&s.MachinesWithoutAssessments<=s.Machines&&s.Machines<=s.Devices&&
        s.NameOnlyDevices<=s.Devices&&s.UnmatchedDevices<=s.Devices-s.Machines&&s.BaselineDevices<=Math.min(s.Devices,s.Baseline)&&
        s.ComparisonDevices<=Math.min(s.Devices,s.Comparison)&&s.ComparisonDevices-s.ComparisonOnlyDevices>=0&&
        s.ComparisonDevices-s.ComparisonOnlyDevices===s.BaselineDevices-s.BaselineOnlyDevices&&
        s.Priorities<=s.Comparison&&s.High+s.Critical<=s.Priorities&&s.Known<=s.Priorities&&s.ExploitReported<=s.Priorities&&
        s.Ended<=s.Priorities&&s.EndedInstallations<=s.Installations&&s.Actions<=s.Comparison&&s.Carried+s.Spanning<=s.Comparison);
      const supplied=new Map();
      let extra=0,applied=0;
      for(const f of r.Inputs) {
        test(['Assessments','Machines','Software','Hunting','CISA KEV','FIRST EPSS'].includes(f.Kind)&&count(f.Bytes,Number.MAX_SAFE_INTEGER)&&
          typeof f.Sha256==='string'&&/^[A-F0-9]{64}$/.test(f.Sha256));
        if(f.Kind==='Hunting'){
          const fields='Rows InventoryRows SoftwareRows UnmatchedInventory AmbiguousInventory EmptyInventory LaterInventory UndatedInventory AdvisoryRows MatchedAdvisories LaterAdvisories DeviceUserRows MatchedDeviceRows LaterDeviceRows';
          check(f,fields);
          test(Object.keys(f).length===fields.split(' ').length+4&&['Array','Value','Results','Rows'].includes(f.Layout)&&
            f.Rows===f.InventoryRows+f.AdvisoryRows+f.DeviceUserRows&&
            f.InventoryRows===f.SoftwareRows+f.UnmatchedInventory+f.AmbiguousInventory+f.EmptyInventory+f.LaterInventory&&
            f.UndatedInventory<=f.SoftwareRows&&f.MatchedAdvisories+f.LaterAdvisories<=f.AdvisoryRows&&
            f.MatchedDeviceRows+f.LaterDeviceRows<=f.DeviceUserRows&&
            (s.AssessmentRows>s.FutureRows||f.SoftwareRows+f.MatchedAdvisories+f.MatchedDeviceRows===0));
          extra+=f.Rows-f.SoftwareRows;
          applied+=f.SoftwareRows;
          continue;
        }
        if(['Assessments','Machines','Software'].includes(f.Kind)) test(Object.keys(f).length===4&&count(f.Rows));
        else test(Object.keys(f).length===3&&!supplied.has(f.Kind));
        supplied.set(f.Kind,(supplied.get(f.Kind)||0)+(f.Rows||0));
      }
      const used=s.AssessmentRows+s.MachineRows+s.SoftwareRows;
      test(used>0&&used+extra<=2000000&&s.FutureSoftware<=(supplied.get('Software')||0)&&
        (s.Installations>0)===(s.SoftwareRows>s.FutureSoftware));
      const ref=r.Reference;
      test(supplied.get('Assessments')===s.AssessmentRows&&(supplied.get('Machines')||0)===s.MachineRows&&
        (supplied.get('Software')||0)+applied===s.SoftwareRows&&Object.keys(ref).length===6&&
        ref.KevSupplied===supplied.has('CISA KEV')&&ref.EpssSupplied===supplied.has('FIRST EPSS'));
      if(ref.KevSupplied){
        const date=ref.KevReleased;
        test(string(ref.KevVersion,48)&&/^[\p{L}\p{Mn}\p{Nd}\p{Pc}.-]+$/u.test(ref.KevVersion)&&
          string(date,28)&&day(date.slice(0,10))&&(date.length===10||
          /T(?:[01]\d|2[0-3]):[0-5]\d:[0-5]\d\.\d{7}Z$/.test(date)));
      }else test(ref.KevVersion===null&&ref.KevReleased===null);
      test((ref.EpssModel===null&&ref.EpssDate===null)||
        (ref.EpssSupplied&&day(ref.EpssDate)&&string(ref.EpssModel,48)&&/^[A-Za-z0-9._-]+$/.test(ref.EpssModel)));
      test(r.Scores===(!r.Reference.EpssSupplied?'Not supplied':!r.Reference.EpssDate?'Undated scores withheld':
        r.Reference.EpssDate>r.AsOf?'Later scores withheld':'Dated reference'));
      const d0=r.Days[0],end=r.Days.at(-1);
      test(d0.Active===s.Baseline&&d0.EndingRows===s.BaselineObservations&&end.Active===s.Comparison&&
        end.Carried===s.Carried&&end.EndingRows===s.ComparisonObservations);
      r.Days.forEach((d,i)=>{
        check(d,'Active InSpan Carried Entered Left StartingRows EndingRows');
        test(reviewDate(d.Date)===from+i&&d.InSpan+d.Carried===d.Active&&d.Active<=s.DistinctFindings&&
          d.Entered<=d.Active&&d.Entered<=d.StartingRows&&d.Left<=s.DistinctFindings&&
          (!i||(d.Left<=r.Days[i-1].Active&&d.Active===r.Days[i-1].Active+d.Entered-d.Left)));
      });
      const devices=new Map(),assets=new Map(),installed=new Set(),findings=new Set(),actions=new Map();
      function identity(d) {
        test(['DeviceId','DeviceName'].includes(d.Identity)&&string(d.DeviceId)&&string(d.Device)&&label(d.Group)&&label(d.Platform)&&
          optional(d.Activity)&&flag(d.DeviceConflict)&&flag(d.Machine)&&(!d.Activity||(d.Machine&&d.Activity<=r.AsOf))&&
          Array.isArray(d.Tags)&&d.Tags.length<=128&&d.Tags.every(t=>string(t,256))&&new Set(d.Tags).size===d.Tags.length);
        const key=reviewKey(d),meta=JSON.stringify([d.Device,d.Activity,d.Group,d.Platform,d.Tags,d.Machine,d.DeviceConflict]);
        if(assets.has(key))test(assets.get(key)===meta);
        else assets.set(key,meta);
        return key;
      }
      function software(d) {
        test(string(d.Software)&&label(d.Vendor)&&label(d.Version)&&label(d.SupportStatus,100)&&optional(d.SupportEnd)&&
          (d.Support===reviewSupport(d,r.AsOf)||(d.Support==='Conflict'&&d.SupportStatus===null&&d.SupportEnd===null)));
        const asset=devices.get(identity(d));
        test(asset||s.OmittedDevices);
        return asset;
      }
      for(const d of r.Devices) {
        check(d,'Baseline Comparison AssessmentRows Installed Ended Carried');
        const k=identity(d);
        test(!devices.has(k)&&d.Comparison<=d.AssessmentRows&&d.Baseline<=d.AssessmentRows&&d.Carried<=d.Comparison&&d.Ended<=d.Installed);
        devices.set(k,{record:d,now:0,before:0,carried:0,installed:0,ended:0});
      }
      for(const p of r.Inventory) {
        const a=software(p),key=reviewApp(p);
        test(!installed.has(key));installed.add(key);
        if(a){a.installed++;if(p.Support==='Ended')a.ended++;}
      }
      r.Actions.forEach((a,i)=>{
        check(a,'Action Findings Devices Cves Critical High Known ExploitReported Ended Carried Priorities');
        test(a.Action===i+1&&a.Findings>0&&a.Cves>0&&a.Devices>0&&a.Findings<=s.Comparison&&a.Devices<=a.Findings&&
          a.Cves<=a.Findings&&a.Priorities<=a.Findings&&a.Known<=a.Priorities&&a.ExploitReported<=a.Priorities&&
          a.Critical+a.High<=a.Priorities&&a.Carried<=a.Findings&&a.Ended<=a.Priorities&&score(a.MaxEpss)&&
          (a.MaxEpss===null||r.Scores==='Dated reference')&&
          tri(a.Available)&&label(a.Update,2048)&&label(a.UpdateId)&&label(a.Vendor)&&label(a.Software)&&label(a.Version));
        actions.set(a.Action,{record:a,rows:[],assets:new Set(),ids:new Set()});
      });
      const relation=(shown,total,omitted)=>test(shown<=total&&total-shown<=Number(omitted));
      const n=(rows,fn)=>rows.reduce((total,x)=>total+(fn(x)?1:0),0);
      r.Findings.forEach((f,i)=>{
        const a=software(f),key=JSON.stringify([reviewApp(f),f.CVE]),source=r.Inputs[f.Input-1];
        check(f,'Input Row DaysSinceSeen Records Action');
        test(count(f.AgeDays,3652059));
        test(!findings.has(key)&&string(f.CVE,33)&&/^CVE-\d{4}-\d{4,24}$/.test(f.CVE)&&
          ['Critical','High','Medium','Low','Unknown'].includes(f.Severity)&&reviewStates.includes(f.State)&&
          flag(f.AtBaseline)&&flag(f.AtComparison)&&flag(f.Conflict)&&flag(f.Priority)&&tri(f.Known)&&tri(f.Available)&&
          tri(f.ExploitReported)&&score(f.Epss)&&(f.Epss===null||r.Scores==='Dated reference')&&optional(f.KnownDate)&&
          f.Known===(f.KnownDate?f.KnownDate<=r.AsOf:r.Reference.KevSupplied?false:null)&&label(f.Update,2048)&&label(f.UpdateId)&&
          source?.Kind==='Assessments'&&f.Row>0&&f.Row<=source.Rows&&f.Records>=1&&f.Records<=s.AssessmentRows&&
          (!i||reviewOrder(r.Findings[i-1],f)<0));
        findings.add(key);
        const first=reviewDate(f.First),last=reviewDate(f.Last),latest=reviewDate(f.LatestObservation);
        const at=f.AtComparison?to:from;
        test((!['Newly observed','Reappeared'].includes(f.State)||first>from)&&
          (f.State!=='No follow-up'||latest+r.InactivityDays<to)&&(f.State!=='Reappeared'||f.Records>1)&&
          (last>=at||!f.Activity||f.Activity<=f.Last));
        test(f.AtBaseline===['Continuing','Later activity','No follow-up'].includes(f.State)&&
          f.AtComparison===['Continuing','Newly observed','Reappeared'].includes(f.State)&&
          first<=at&&last>=first&&latest>=last&&f.AgeDays===at-first&&f.DaysSinceSeen===Math.max(0,at-last)&&
          (f.AtComparison?(last===latest&&(last>=to||!f.Activity||f.Activity<=f.Last)):
            (latest<to&&f.State===(f.Activity&&f.Activity>f.LatestObservation?'Later activity':'No follow-up')))&&
          f.DaysSinceSeen<=r.InactivityDays&&f.Evidence===(at>last?'Grace period':at===last?'Last seen':at===first?'First seen':'Within interval'));
        test(f.Priority===(f.AtComparison&&(f.Known===true||f.ExploitReported===true||
          ['Critical','High'].includes(f.Severity)||f.Support==='Ended')));
        if(f.Conflict)test(f.Severity==='Unknown'&&f.Update===null&&f.UpdateId===null&&f.Available===null);
        if(a){if(f.AtBaseline)a.before++;if(f.AtComparison){a.now++;if(at>last)a.carried++;}}
        if(!f.AtComparison||f.Conflict)test(f.Action===0);
        else {
          const group=actions.get(f.Action);
          test(f.Action>0&&f.Action<=s.Actions&&(group||s.OmittedActions));
          if(group) {
            const update=group.record;
            test(update.Vendor===f.Vendor&&update.Update===f.Update&&update.UpdateId===f.UpdateId&&update.Available===f.Available&&
              ((f.Update||f.UpdateId)?update.Software===null&&update.Version===null:update.Software===f.Software&&update.Version===f.Version));
            group.rows.push(f);group.assets.add(reviewKey(f));group.ids.add(f.CVE);
          }
        }
      });
      for(const [status,k] of reviewStates.map((s,i)=>[s,['NewlyObserved','Continuing','Reappeared','LaterActivity','NoFollowUp'][i]]))
        relation(n(r.Findings,f=>f.State===status),s[k],s.Omitted);
      const active=r.Findings.filter(f=>f.AtComparison);
      relation(active.length,Math.min(s.Comparison,r.Findings.length),false);
      relation(n(r.Findings,f=>f.Conflict||f.Support==='Conflict'),s.Conflicts,s.Omitted);
      const signals=[['High',f=>f.Severity==='High'],['Critical',f=>f.Severity==='Critical'],
        ['Known',f=>f.Known===true],['ExploitReported',f=>f.ExploitReported===true],['Carried',f=>f.DaysSinceSeen>0],
        ['Ended',f=>f.Support==='Ended'],['Priorities',f=>f.Priority]];
      function checkScope(rows,totals,partial,groups=[]) {
        const left={};
        for(const [field,predicate] of signals) {
          const covered=groups.reduce((sum,g)=>sum+g[field],n(rows,predicate));
          relation(covered,totals[field],partial);
          left[field]=totals[field]-covered;
        }
        const severity=left.High+left.Critical;
        test(Math.max(severity,left.Known,left.Ended,left.ExploitReported)<=left.Priorities&&
          left.Priorities<=severity+left.Known+left.Ended+left.ExploitReported);
      }
      checkScope(active,s,s.Comparison-active.length);
      relation(n(active,f=>f.Last>r.AsOf),s.Spanning,s.Comparison-active.length);
      const members=r.Actions.reduce((total,x)=>total+x.Findings,0)+s.OmittedActions;
      const outside=active.filter(f=>f.Action>r.Actions.length);
      const repeated=outside.length-new Set(outside.map(f=>f.Action)).size;
      test(members+repeated+n(active,f=>f.Conflict)<=s.Comparison&&(s.OmittedActions||members+s.Conflicts>=s.Comparison));
      const other=active.filter(f=>!f.Action||f.Action>r.Actions.length);
      checkScope(other,s,s.Comparison-(members-s.OmittedActions)-other.length,r.Actions);
      for(const g of actions.values()){
        const a=g.record,partial=a.Findings-g.rows.length;
        test(a.Findings-g.rows.length<=s.Comparison-active.length);
        relation(g.rows.length,a.Findings,partial);relation(g.assets.size,a.Devices,partial);relation(g.ids.size,a.Cves,partial);
        checkScope(g.rows,a,partial);
        const maximum=g.rows.reduce((v,row)=>row.Epss!==null&&(v===null||row.Epss>v)?row.Epss:v,null);
        test(partial?(maximum===null||(a.MaxEpss!==null&&maximum<=a.MaxEpss)):maximum===a.MaxEpss);
      }
      for(const a of devices.values()) {
        relation(a.now,a.record.Comparison,s.Comparison-active.length);relation(a.before,a.record.Baseline,s.Omitted);
        relation(a.carried,a.record.Carried,s.Comparison-active.length);
        relation(a.installed,a.record.Installed,s.OmittedInstallations);relation(a.ended,a.record.Ended,s.OmittedInstallations);
      }
      for(const [field,fn] of [['BaselineDevices',d=>d.Baseline],['ComparisonDevices',d=>d.Comparison],
        ['BaselineOnlyDevices',d=>d.Baseline&&!d.Comparison],['ComparisonOnlyDevices',d=>d.Comparison&&!d.Baseline],
        ['DeviceConflicts',d=>d.DeviceConflict],['Machines',d=>d.Machine],['NameOnlyDevices',d=>d.Identity==='DeviceName'],
        ['MachinesWithoutAssessments',d=>d.Machine&&!d.AssessmentRows],['UnmatchedDevices',d=>!d.Machine&&d.AssessmentRows]])
        relation(n(r.Devices,fn),s[field],s.OmittedDevices);
      relation(n(r.Inventory,p=>p.Support==='Ended'),s.EndedInstallations,s.OmittedInstallations);
      relation(n(r.Inventory,p=>p.Support==='Conflict'),s.InventoryConflicts,s.OmittedInstallations);
      return true;
    } catch { return false; }
  }
  function reviewChart(r) {
    const days=r.Days,last=days.length-1,peak=Math.max(1,...days.map(d=>d.Active));
    const chart=svg('svg',{viewBox:'0 0 640 156',preserveAspectRatio:'none','aria-hidden':'true'});
    const x=i=>2+636*i/last, y=n=>151-144*n/peak;
    for(const level of [0,.5,1]) chart.append(svg('line',{x1:0,x2:640,y1:y(peak*level),y2:y(peak*level),stroke:'var(--border)'}));
    for(const [field,color] of [['Active','var(--c4)'],['InSpan','var(--c1)']]) {
      const curve=days.map((d,i)=>(i?'H'+x(i)+'V':'M2 ')+y(d[field])).join('');
      let base='V151H2Z';
      if(field==='Active') {
        base='V'+y(days[last].InSpan);
        for(let i=last;i>0;i--)base+='V'+y(days[i-1].InSpan)+'H'+x(i-1);
        base+='Z';
      }
      chart.append(svg('path',{d:curve+base,fill:color,'fill-opacity':'.26'}),
        svg('path',{d:curve,stroke:color,fill:'none','stroke-width':2,'vector-effect':'non-scaling-stroke'}));
    }
    const marker=svg('line',{y1:2,y2:151,stroke:'var(--ink)','stroke-dasharray':'3 3'});
    const dot=svg('circle',{r:4,stroke:'var(--surface)','stroke-width':2,fill:'var(--ink)'});
    chart.append(marker,dot);
    const output=el('output','review-date');
    const dial=el('input','scrub');
    dial.type='range';dial.min=0;dial.max=last;dial.value=last;
    dial.setAttribute('aria-label','Review day');
    function inspect(i) {
      const row=days[i],label=row.Date+' · '+fmt(row.Active)+' open · '+fmt(row.Carried)+' carried';
      output.textContent=label;
      dial.setAttribute('aria-valuetext',label);dial.value=i;
      marker.setAttribute('x1',x(i));marker.setAttribute('x2',x(i));
      dot.setAttribute('cx',x(i));dot.setAttribute('cy',y(row.Active));
    }
    function point(e) {
      const box=chart.getBoundingClientRect();
      inspect(Math.round(last*Math.min(1,Math.max(0,(e.clientX-box.left)/box.width))));
    }
    chart.addEventListener('pointermove',point);chart.addEventListener('pointerdown',point);
    dial.oninput=()=>inspect(+dial.value);
    inspect(last);
    const labels=el('div','review-key',el('span','','Within reported intervals'),el('span','','Grace period'));
    const scale=el('div','chart-scale',el('span','',fmt(peak)),el('span','','0'));
    return panel(head('Open findings',null,output),body(labels,
      el('div','chart-zone review-curve',scale,chart),dial,
      el('div','line review-bounds',el('span','',r.Baseline),el('span','',r.AsOf)),
      hint('The chart reconstructs intervals between reported dates. It does not show daily scans.')));
  }

  function showRemediation(report) {
    if(!validRemediation(report)) {
      main.append(notice('Invalid remediation review. Check the source links, dates and counts.'));
      return;
    }
    const r=report.Remediation,s=r.Summary;
    const sections=['Worklist','Compare scope','Updates','Devices','Software','Daily counts','Evidence'];
    const yes=v=>v==null?'Unknown':v?'Yes':'No';
    const selection=el('div','review-target');
    let currentGrid=null;
    const limited=s.Omitted+s.OmittedActions+s.OmittedInstallations+s.OmittedDevices;
    const tone=v=>v==='No follow-up'?'warn':v==='Later activity'?'neutral':'info';
    const support=v=>tag(v,v==='Ended'?'bad':['Conflict','Upcoming'].includes(v)?'warn':'neutral');
    const level=v=>tag(v,v==='Critical'?'bad':v==='High'?'warn':v==='Unknown'?'neutral':'info');
    const join=d=>d.Tags.join(' · ');
    const age=x=>x.AgeDays+' d';
    const update=x=>x.Update||x.UpdateId||(x.Available===false?'No update reported':'No update label');
    const labels=reviewStates.map((name,i)=>[name,[s.NewlyObserved,s.Continuing,s.Reappeared,s.LaterActivity,s.NoFollowUp][i]]);
    const transitions=el('div','review-steps');
    for(const [state,count] of labels) {
      const b=button('',()=>{change('Worklist',state);selection.scrollIntoView({block:'nearest'});},'review-state');
      b.setAttribute('aria-label','Show '+state.toLowerCase());
      b.append(el('span','',state),track(count/Math.max(1,s.Tracked)),el('strong','',fmt(count)),icon('next'));
      transitions.append(b);
    }
    const flow=panel(head('Changes since baseline',fmt(s.Baseline)+' open at baseline · '+fmt(s.Comparison)+' at review'),
      body(transitions,hint('Later activity means the device reported again after the last finding. Neither absence category proves a fix.')));
    main.append(el('div','metrics',
      kpi('Open at review',fmt(s.Comparison),fmt(s.ComparisonDevices)+' devices','exposure'),
      kpi('Priority findings',fmt(s.Priorities),fmt(s.Known)+' listed as known exploited','shield','purple'),
      kpi('Carried forward',fmt(s.Carried),r.InactivityDays+'-day inactivity window','clock'),
      kpi('Devices covered',fmt(s.Devices),fmt(s.Devices-s.Machines+s.MachinesWithoutAssessments-s.UnmatchedDevices)+' without assessment rows','device')),
      el('div','graphs review-summary',reviewChart(r),flow));
    if(limited) main.append(notice('Totals use all records. '+fmt(s.Omitted)+' findings omitted from detail, along with '+
      fmt(s.OmittedActions)+' update groups, '+fmt(s.OmittedDevices)+' devices and '+fmt(s.OmittedInstallations)+
      ' software rows. Filters apply to retained rows. Use -FullCsv on import for the complete worklist.'));
    if(s.Conflicts+s.DeviceConflicts+s.InventoryConflicts)
      main.append(notice('Conflicting evidence affects '+fmt(s.Conflicts)+' findings, '+fmt(s.DeviceConflicts)+' devices and '+
        fmt(s.InventoryConflicts)+' software records. Disputed labels are withheld.'));
    if(!s.AssessmentRows||!s.ComparisonObservations)
      main.append(notice('No assessment row has a last-seen date on the review day. Check export coverage before drawing conclusions.'));
    const bar=el('div','review-nav');
    main.append(bar,selection);
    const coverage=()=>limited?hint('Linked detail is limited to rows retained in the dashboard.'):null;
    function openFinding(f) {
      const source=r.Inputs[f.Input-1];
      detail(f.CVE,
        el('div','actions',tag(f.State,tone(f.State)),level(f.Severity),support(f.Support)),
        group('Observation',descriptions([['Device',f.Device],['Device ID',f.DeviceId],['Identity',f.Identity],['Product',f.Software],
          ['Version',f.Version],['Vendor',f.Vendor],['First date',f.First],['Last date',f.Last],
          ['Latest observation',f.LatestObservation],['Last device activity',f.Activity],['At baseline',yes(f.AtBaseline)],
          ['At review',yes(f.AtComparison)],['Evidence',f.Evidence],[f.AtComparison?'Age at review':'Age at baseline',age(f)],['Interval rows',f.Records]])),
        group('Review evidence',descriptions([['KEV date',f.KnownDate],['Reported exploit',yes(f.ExploitReported)],
          ['EPSS',f.Epss],['Support status',f.SupportStatus],['Support ends',f.SupportEnd],['Update',f.Update],
          ['Update ID',f.UpdateId],['Available',yes(f.Available)],['Conflicting rows',yes(f.Conflict)]])),
        group('Selected source',hint('Input '+f.Input+' · row '+f.Row+' · SHA-256'),el('code','review-digest',source.Sha256),
          hint('Dates, activity and support may come from other inputs. Source numbers refer to the order shown under Evidence.')));
    }
    const linked=rows=>grid('Linked findings',rows,[col('CVE','CVE'),col('Device','Device'),col('Product','Software'),col('Version','Version'),
      col('State','State'),col('Severity','Severity',level),col('Last','Last')],{size:5,skipPrint:true,blank:'No retained findings for this selection.'});
    function openDevice(d) {
      const key=reviewKey(d),rows=r.Findings.filter(f=>reviewKey(f)===key),inventory=r.Inventory.filter(f=>reviewKey(f)===key);
      detail(d.Device,coverage(),descriptions([['Device ID',d.DeviceId],['Identity',d.Identity],['Platform',d.Platform],['Group',d.Group],
        ['Tags',join(d)],['Machine record',yes(d.Machine)],['Last activity',d.Activity],['Conflicting labels',yes(d.DeviceConflict)]]),
        linked(rows),grid('Linked software',inventory,[col('Product','Software'),col('Version','Version'),
          col('Support','Support',support),col('Ends','SupportEnd')],{size:5,skipPrint:true,blank:'No retained software inventory for this device.'}));
    }
    function openAction(a) {
      detail(update(a),coverage(),descriptions([['Update ID',a.UpdateId],['Vendor',a.Vendor],['Available',yes(a.Available)],
        ['Findings',a.Findings],['Devices',a.Devices],['Priority',a.Priorities],['Carried',a.Carried]]),
        linked(r.Findings.filter(f=>f.Action===a.Action)));
    }
    const assets=[openCol('Device','Device',openDevice),col('Group','Group'),col('Platform','Platform'),col('Tags',join)];
    const deviceFilters=rows=>[
      ['Device groups',d=>d.Group],['Operating systems',d=>d.Platform],
      ['Device tags',join,'',[...new Set(rows.flatMap(d=>d.Tags))].sort(collator.compare),(d,v)=>d.Tags.includes(v)]
    ];
    const identity=[col('Device ID','DeviceId'),col('Identity','Identity'),col('Machine record','Machine'),col('Label conflict','DeviceConflict')];
    const application=[col('Vendor','Vendor'),col('Software','Software'),col('Version','Version')];
    const supportCols=[col('Support','Support',support),col('Ends','SupportEnd'),col('Reported status','SupportStatus')];
    function worklist(state) {
      const flags={
        'Priority':f=>f.Priority,'Known exploited':f=>f.Known,'Exploit reported':f=>f.ExploitReported,
        'Support ended':f=>f.Support==='Ended','Update unavailable':f=>f.Available===false,
        'Carried forward':f=>f.AtComparison&&f.Evidence==='Grace period','Conflicting evidence':f=>f.Conflict||f.Support==='Conflict'
      };
      const count=el('span','review-count');
      count.setAttribute('aria-live','polite');
      return grid('Finding worklist',r.Findings,[
        openCol('CVE','CVE',openFinding),col('State','State',x=>tag(x,tone(x))),col('Severity','Severity',level),
        assets[0],col('Product','Software'),col('Version','Version'),numCol('Age (days)','AgeDays'),
        col('Evidence','Evidence'),col('First','First'),col('Last','Last'),col('Latest observation','LatestObservation'),
        col('Device activity','Activity'),numCol('Days since seen','DaysSinceSeen'),col('Priority','Priority'),col('Known exploited','Known'),
        col('Known date','KnownDate'),col('Exploit reported','ExploitReported'),col('EPSS','Epss',v=>fmt(v,6),true),...supportCols,
        col('Available','Available'),col('Update','Update'),col('Update ID','UpdateId'),col('Vendor','Vendor'),
        ...assets.slice(1),...identity,col('At baseline','AtBaseline'),col('At review','AtComparison'),col('Conflict','Conflict'),
        numCol('Update group','Action'),numCol('Records','Records'),numCol('Input','Input'),numCol('Row','Row')
      ],{action:count,sub:'Select a CVE or device to inspect the evidence. CSV includes all columns for the filtered rows.',
        columnSets:{
          'Summary':['CVE','State','Severity','Device','Product','Version','Age (days)','Evidence','Support'],
          'Observation dates':['CVE','Device','First','Last','Latest observation','Device activity','Days since seen'],
          'Support and updates':['CVE','Device','Product','Support','Ends','Reported status','Available','Update','Update ID'],
          'Priority signals':['CVE','Device','Severity','Priority','Known exploited','Known date','Exploit reported','EPSS','Conflict'],
          'Source records':['CVE','Device','Device ID','Group','Platform','Identity','Records','Input','Row'],
          'All columns':null
        },columnsLabel:'Worklist columns',
        onFiltered:rows=>{count.textContent=fmt(rows.length)+' findings · '+fmt(new Set(rows.map(reviewKey)).size)+' devices';},
        filters:[
          ['Finding scope',f=>f.State,state,['At review','At baseline',...reviewStates],
            (f,v)=>v==='At review'?f.AtComparison:v==='At baseline'?f.AtBaseline:f.State===v],
          ['Review signals',f=>f.Priority,'',Object.keys(flags),(f,v)=>flags[v](f)],
          ['Severities',d=>d.Severity],...deviceFilters(r.Findings)],
        inputs:[['Minimum age in days',(f,v)=>/^\d+$/.test(v)&&f.AgeDays>=Number(v)]],printLimit:250,printColumns:8});
    }
    function scopeView() {
      const area=el('div','review-evidence');
      const fields=el('div','review-sets'),summary=el('div','review-cohort'),list=el('div','review-target');
      summary.setAttribute('aria-live','polite');
      const selectors=[];
      let queue,current,summaryRow;
      function facet(label,values,read) {
        const input=el('select');
        input.multiple=true;input.size=5;
        input.setAttribute('aria-label','Scope by '+label);
        for(const [key,name] of values) input.add(new Option(name,key));
        input.onchange=refresh;
        selectors.push({input,read});
        fields.append(el('label','',label[0].toUpperCase()+label.slice(1),input));
      }
      const strings=values=>[...new Set(values.filter(Boolean))].sort(collator.compare).map(t=>[t,t]);
      const devices=new Map();
      for(const row of r.Findings) devices.set(reviewKey(row),row.Device+' · '+row.Identity+' '+row.DeviceId);
      facet('device',[...devices].sort((a,b)=>collator.compare(a[1],b[1])),d=>[reviewKey(d)]);
      facet('group',strings(r.Findings.map(f=>f.Group)),d=>[d.Group]);
      facet('platform',strings(r.Findings.map(f=>f.Platform)),d=>[d.Platform]);
      facet('tag',strings(r.Findings.flatMap(f=>f.Tags)),d=>d.Tags);
      facet('severity',strings(r.Findings.map(f=>f.Severity)),d=>[d.Severity]);
      const signal=select('Queue signal',[['','All signals'],['Known exploited','Known exploited'],['Exploit reported','Exploit reported'],
        ['Priority','Priority']],'',draw);
      const ageLimit=el('input');
      ageLimit.type='number';ageLimit.min=0;ageLimit.step=1;ageLimit.placeholder='Age in days';ageLimit.setAttribute('aria-label','Queue age in days');
      ageLimit.oninput=draw;
      const ended=el('input');ended.type='checkbox';ended.onchange=draw;
      const reset=button('Reset scope',()=>{
        selectors.forEach(({input})=>{input.selectedIndex=-1;});
        ageLimit.value='';ended.checked=false;signal.value='';refresh();
      });
      const exportCounts=button('Export counts',()=>csv([summaryRow],Object.keys(summaryRow).map(k=>col(k,k)),'Scoped-counts'),'','download');
      const controls=el('div','actions review-flags',signal,ageLimit,el('label','row',ended,'Only ended support'));
      const scope=panel(head('Period comparison','Select one or more options in each list. An empty list includes every value.',
        el('div','actions',reset,exportCounts)),body(fields,summary,
        hint('The counts above use the selected scope. The next three controls narrow the active worklist only.'),controls));
      area.append(scope,list);
      area.dispose=()=>queue?.dispose?.();
      function refresh(){
        const rules=selectors.map(({input,read})=>({read,keys:new Set([...input.selectedOptions].map(o=>o.value))}));
        current=r.Findings.filter(f=>rules.every(({keys,read})=>!keys.size||read(f).some(k=>keys.has(k))));
        const before=new Set(),now=new Set(),counts=new Map(reviewStates.map(k=>[k,0]));
        for(const f of current){
          if(f.AtBaseline)before.add(reviewKey(f));
          if(f.AtComparison)now.add(reviewKey(f));
          counts.set(f.State,counts.get(f.State)+1);
        }
        const unique=(a,b)=>[...a].filter(k=>!b.has(k)).length;
        const filtered=rules.some(rule=>rule.keys.size);
        const partial=filtered&&s.Omitted>0;
        const names=['NewlyObserved','Continuing','Reappeared','LaterActivity','NoFollowUp'];
        if(!filtered)reviewStates.forEach((state,i)=>counts.set(state,s[names[i]]));
        summaryRow={Baseline:r.Baseline,Comparison:r.AsOf,
          Coverage:partial?'Retained findings only':'Complete counts',
          'At baseline':filtered?current.filter(f=>f.AtBaseline).length:s.Baseline,
          'At review':filtered?current.filter(f=>f.AtComparison).length:s.Comparison,
          'Devices only at baseline':partial?'Unknown':filtered?unique(before,now):s.BaselineOnlyDevices,
          'Devices only at review':partial?'Unknown':filtered?unique(now,before):s.ComparisonOnlyDevices,
          ...Object.fromEntries(counts),'Omitted findings':s.Omitted};
        selectors.forEach(({input})=>{summaryRow[input.getAttribute('aria-label')]=[...input.selectedOptions].map(o=>o.text).join(' | ');});
        const badges=[...counts].map(([label,num])=>tag(fmt(num)+' '+label.toLowerCase(),tone(label)));
        summary.replaceChildren(
          ...(partial?[notice('Retained findings only. Missing rows can change the scope and device counts.')]:[]),
          el('div','review-totals',
            ...['At baseline','At review','Devices only at baseline','Devices only at review'].map(name=>
              el('div','',el('strong','',summaryRow[name]==='Unknown'?'Unknown':fmt(summaryRow[name])),el('span','',name)))),
          el('div','review-badges',...badges));
        draw();
      }
      function draw(){
        const min=ageLimit.valueAsNumber,skip=!ageLimit.validity.valid;
        const rows=current.filter(f=>!skip&&f.AtComparison&&(!ended.checked||f.Support==='Ended')&&
          (!Number.isFinite(min)||f.AgeDays>=min)&&(!signal.value||(signal.value==='Known exploited'?f.Known:
          signal.value==='Exploit reported'?f.ExploitReported:f.Priority)));
        queue?.dispose?.();
        queue=grid('Scoped findings',rows,[openCol('CVE','CVE',openFinding),assets[0],col('State','State'),col('Severity','Severity',level),
          col('Product','Software'),col('Version','Version'),numCol('Age (days)','AgeDays'),col('Support','Support',support),
          col('First','First'),col('Last','Last'),col('Known exploited','Known'),col('Exploit reported','ExploitReported'),
          col('Update','Update'),col('Update ID','UpdateId'),col('Vendor','Vendor'),col('Device ID','DeviceId'),col('Identity','Identity'),
          ...assets.slice(1),numCol('Input','Input'),numCol('Row','Row')],
          {sub:skip?'Enter a whole number of days starting at zero.':fmt(rows.length)+' open findings on '+
            fmt(new Set(rows.map(reviewKey)).size)+' devices in the retained worklist.',printLimit:250,printColumns:8});
        list.replaceChildren(queue);
      }
      refresh();
      return area;
    }
    const tabs={
      Worklist:worklist,
      'Compare scope':scopeView,
      Updates:()=>grid('Update coverage',r.Actions,[
        openCol('Reported action',update,openAction),numCol('Priority','Priorities'),numCol('Devices','Devices'),
        numCol('Findings','Findings'),numCol('CVEs','Cves'),numCol('Critical','Critical'),numCol('High','High'),
        numCol('Known exploited','Known'),numCol('Exploit reported','ExploitReported'),numCol('Support ended','Ended'),
        numCol('Carried','Carried'),col('Highest EPSS','MaxEpss',v=>fmt(v,6),true),col('Update ID','UpdateId'),
        col('Update','Update'),col('Available','Available'),...application,numCol('Group number','Action')
      ],{sub:'Select an update to see linked findings. Counts exclude conflicting recommendations. Devices may appear in several groups.',
        filters:[['Update availability',d=>yes(d.Available)],['Vendors',d=>d.Vendor]],printLimit:250}),
      Devices:()=>grid('Device coverage',r.Devices,[assets[0],numCol('At baseline','Baseline'),numCol('At review','Comparison'),
        numCol('Carried','Carried'),numCol('Assessment rows','AssessmentRows'),numCol('Installed','Installed'),
        numCol('Support ended','Ended'),col('Last activity','Activity'),...assets.slice(1),...identity],
        {sub:'A device with zero matching assessments can still have incomplete coverage. Select its name to inspect retained software and findings.',
          filters:[['Coverage',d=>!d.AssessmentRows?'No assessment':d.Machine?'Matched':'No machine record'],...deviceFilters(r.Devices)],printLimit:250}),
      Software:()=>grid('Installed software',r.Inventory,[assets[0],...application,...supportCols,...assets.slice(1),...identity],
        {sub:'Separate inventory export. Product joins require the same device, vendor, product and version.',
          filters:[['Support states',d=>d.Support],...deviceFilters(r.Inventory)],printLimit:250}),
      'Daily counts':()=>grid('Daily findings',r.Days,[col('Day','Date'),numCol('Open','Active'),numCol('In intervals','InSpan'),
        numCol('Carried','Carried'),numCol('Entered','Entered'),numCol('Left','Left'),numCol('First dates','StartingRows'),
        numCol('Last dates','EndingRows')],{sub:'Distinct findings enter and leave the reconstructed series. First and last dates count input rows, including overlaps.',printLimit:366}),
      Evidence:()=>{
        const sources=grid('Saved inputs',r.Inputs.map((f,i)=>({...f,number:i+1})),[numCol('Input','number'),col('Kind','Kind'),
          numCol('Rows','Rows'),numCol('Bytes','Bytes'),col('SHA-256','Sha256')],{sub:'Compare a hash with the original file to confirm its identity. The report omits local source paths.'});
        const detail=el('div','review-evidence',el('div','pair',
          panel(head('Coverage'),body(descriptions([
            ['Assessment rows',fmt(s.AssessmentRows)],['Machine rows',fmt(s.MachineRows)],['Software rows',fmt(s.SoftwareRows)],
            ['Findings outside both dates',fmt(s.OutsideEndpoints)],['Names without IDs',fmt(s.NameOnlyDevices)],
            ['Unmatched devices',fmt(s.UnmatchedDevices)],['Only at baseline',fmt(s.BaselineOnlyDevices)],['Only at review',fmt(s.ComparisonOnlyDevices)],
            ['Excluded future rows',fmt(s.FutureMachines+s.FutureRows+s.FutureSoftware)],['Intervals beyond review',fmt(s.SpanningRows)]
          ]))),
          panel(head('Reference dates'),body(descriptions([['CISA catalog',r.Reference.KevVersion],['Catalog release',r.Reference.KevReleased],
            ['EPSS model',r.Reference.EpssModel],['EPSS day',r.Reference.EpssDate],['Scores',r.Scores]]),
            ...(r.Reference.KevSupplied&&r.Reference.KevReleased.slice(0,10)<r.AsOf?[
              hint('The CISA catalog was released before the review day. A CVE without a match may have been added later.')]:[]),
            hint('Priorities use reported critical or high severity, known exploitation by the review day, a supplied exploit signal or ended support.'),
            hint('Machine activity through the review day informs both dates. A grace period applies when there is no later machine reading.')))),sources);
        const hunting=savedHuntingTable(r.Inputs);
        if(hunting)detail.insertBefore(hunting,sources);
        detail.dispose=()=>{sources.dispose?.();hunting?.dispose?.();};
        return detail;
      }
    };
    function change(next,state='At review') {
      currentGrid?.dispose?.();
      const nextGrid=tabs[next](state);
      selection.replaceChildren(nextGrid);
      currentGrid=nextGrid;
      bar.replaceChildren(segments('Remediation views',sections,next,v=>change(v)));
    }
    change('Worklist');
  }
