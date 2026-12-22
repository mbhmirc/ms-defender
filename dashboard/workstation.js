  // Trusted layouts. Width excludes derived values. Names are labels only.
  const stationLayouts={
    Memory:{width:26,
      columns:'time os_up_h boot os_build np_mb pp_bytes_mb pp_resident_mb stby_core_mb stby_norm_mb stby_res_mb freezero_mb avail_mb commit_mb commit_limit_mb modified_mb cache_resident_mb drv_resident_mb code_resident_mb ws_total_mb ws_priv_mb handles threads procs pgin_s pgout_s pagefiles commit_pct headroom_mb page_balance_mb'.split(' '),
      units:'- h - - MiB MiB MiB MiB MiB MiB MiB MiB MiB MiB MiB MiB MiB MiB MiB MiB count count count pages/s pages/s - % MiB MiB'.split(' ')},
    Response:{width:14,
      columns:'time probes hung nofg p50_ms p90_ms p99_ms max_ms fg_proc fg_procs_seen cpu_pct pgread_s availmb fgfault hung_pct'.split(' '),
      units:'- count count count ms ms ms ms - count % reads/s MiB count %'.split(' ')},
    Desktop:{width:22,
      columns:'time dwm_pid dwm_up_h os_up_h cpu_pct hot_tid hot_pct pass_per_s p50_ms p90_ms ms_per_pass ms_per_pass_hot private_mb gpu_local_mb gpu_pct handles threads top_windows vis_windows crd_capturing gdi_objects user_objects cpu_cores'.split(' '),
      units:'- - h h %/core - %/core passes/s ms ms ms ms MiB MiB % count count count count flag count count cores'.split(' ')},
    Cpu:{width:24,
      columns:'time machine_pct busy_cores acct_cores proc_total idle_proc dpc isr n_new n_gone n_proc enum_ms top1 top1_pct top2 top2_pct top3 top3_pct top4 top4_pct top5 top5_pct top6 top6_pct host_busy_cores host_gap_cores source_gap_cores host_dpc_cores host_isr_cores'.split(' '),
      units:'- % cores cores cores cores cores cores count count count ms - %/core - %/core - %/core - %/core - %/core - %/core cores cores cores cores cores'.split(' ')},
    Pool:{width:16,
      columns:'time os_up_h os_build tag tag_hex paged_kb np_kb paged_allocs np_allocs sum_paged_mb sum_np_mb pdh_paged_mb pdh_np_mb pdh_paged_resident_mb avail_mb vmmem_mb tag_kb paged_allocs_u32 np_allocs_u32'.split(' '),
      units:'- h - - - KiB KiB - - MiB MiB MiB MiB MiB MiB MiB KiB count count'.split(' ')},
    Processes:{width:7,
      columns:'Name ProcId CpuPct PrivMB WsMB Handles Threads cpu_cores'.split(' '),
      units:'- - %/core MiB MiB count count cores'.split(' ')},
    Events:{width:5,
      columns:'TimeCreated Id ProviderName LevelDisplayName Message'.split(' '),
      units:'- - - - -'.split(' ')}
  };
  // Rebuild every summary independently of the PowerShell reader. Decimal
  // calculations use millionths and ties round away from zero.
  function validWorkstation(report) {
    try {
      const t=report.Workstation,m=report.ReportMetadata;
      const check=v=>{if(!v)throw Error('Station record');};
      const schema=(row,names)=>check(row&&typeof row==='object'&&!Array.isArray(row)&&
        Object.keys(row).length===names.length&&names.every(k=>Object.hasOwn(row,k)));
      const same=(actual,expected)=>{
        schema(actual,Object.keys(expected));
        for(const [k,v] of Object.entries(expected))check(actual[k]===v);
      };
      const count=(n,max,min=0)=>Number.isSafeInteger(n)&&n>=min&&n<=max;
      const list=(a,max,min=0)=>check(Array.isArray(a)&&count(a.length,max,min));
      const notAvailable=s=>s===''||s==='na';
      const textOk=(s,width,lines=false)=>check(typeof s==='string'&&s.length<=width&&
        !/[\p{Cc}\p{Cs}]/u.test(lines?s.replace(/[\n\r\t]/g,''):s));
      const fixedTime=s=>s.length===19?s+'.000':s;
      const validClock=(s,fractions=false)=>{
        check(typeof s==='string'&&(s.length===19||fractions&&s.length===23)&&
          /^[0-9]{4}-[0-9]{2}-[0-9]{2} [0-9]{2}:[0-9]{2}:[0-9]{2}(?:\.[0-9]{3})?$/.test(s)&&!s.startsWith('0000'));
        const stamp=fixedTime(s).replace(' ','T')+'Z';
        check(new Date(stamp).toISOString()===stamp);
      };
      const scale=1000000n,pct=100n*scale;
      const divide=(a,b)=>a<0n?-((-a+b/2n)/b):(a+b/2n)/b;
      const print=n=>n===null?null:n<0n?'-'+print(-n):String(n/scale)+('.'+String(n%scale).padStart(6,'0')).replace(/\.?0+$/,'');
      const read=(s,signed=false)=>{
        if(notAvailable(s))return null;
        check(/^-?[0-9]{1,14}(?:\.[0-9]{1,6})?$/.test(s)&&(signed||s[0]!=='-'));
        const [i,f='']=s.replace(/^-/,'').split('.');
        return (BigInt(i)*scale+BigInt(f.padEnd(6,'0')))*(s[0]==='-'?-1n:1n);
      };
      const integer=(n,max=4294967295n*scale)=>{
        check(n!==null&&n%scale===0n&&n>=0n&&n<=max);
        return n;
      };
      const alloc=s=>{
        const v=read(s,true);
        if(v===null)return null;
        check(v>=-2147483648n*scale);
        return integer(v<0n?v+4294967296n*scale:v);
      };
      const diff=(a,b)=>a===null||b===null?null:a-b;
      const less=(a,b)=>a!==null&&b!==null&&a<b;
      const times=(v,num,den)=>v===null?null:divide(v*num,den);
      const sum=(...a)=>a.includes(null)?null:a.reduce((x,y)=>x+y);
      check(m.Kind==='Workstation'&&m.SchemaVersion===3&&m.PrivateOutput===true&&!m.Redacted);
      list(report.PerformanceImpactTable,0);
      schema(t,'Version LogicalProcessors AvailableWarningMiB CommitWarningPercent Sources Readings Windows Trends Groups'.split(' '));
      check(t.Version===1&&count(t.LogicalProcessors,4096)&&count(t.AvailableWarningMiB,16777216,1)&&count(t.CommitWarningPercent,100,1));
      list(t.Sources,32,1);list(t.Windows,1024,1);list(t.Readings,50000,1);list(t.Trends,65536);list(t.Groups,50000);
      const cpu=BigInt(t.LogicalProcessors),low=BigInt(t.AvailableWarningMiB)*scale,high=BigInt(t.CommitWarningPercent);
      const hashes=new Set(),windows=[],trends=[],groups=[],encoder=new TextEncoder();
      let bytes=0,cells=0,chars=0,index=0;
      for(const [k,s] of t.Sources.entries()){
        schema(s,'Id Bytes Records Segments Flagged Missing FileName Sha256 Format Columns'.split(' '));
        textOk(s.FileName,255);
        check(s.Id===k+1&&s.FileName.length>4&&/\.csv$/i.test(s.FileName)&&!/[\\/:*?"<>|]/.test(s.FileName));
        check(typeof s.Sha256==='string'&&/^[A-F0-9]{64}$/.test(s.Sha256)&&!hashes.has(s.Sha256));
        hashes.add(s.Sha256);
        check(count(s.Bytes,8388608,1)&&(bytes+=s.Bytes)<=16777216&&count(s.Records,50000,1));
        const type=s.Format;
        check(typeof type==='string'&&Object.hasOwn(stationLayouts,type));
        const {columns,units,width}=stationLayouts[type];
        list(s.Columns,columns.length,columns.length);
        check(columns.every((name,i)=>s.Columns[i]===name));
        const timed=type!=='Processes'&&type!=='Events';
        const processes=new Set(),parallel=new Set(),series=new Map(),summaries=new Map();
        const minWidth=type==='Desktop'?20:type==='Response'?11:width;
        let csvChars=columns.slice(0,minWidth).join(',').length,csvUtf8=csvChars;
        let old,window,segment=0,flags=0,missing=0,osHours=null,desktopHours=null;
        for(let record=1;record<=s.Records;record++){
          const r=t.Readings[index++];
          schema(r,'SourceId Record Segment Width Marker Review Values'.split(' '));
          check((cells+=columns.length)<=750000&&(r.Width===width||(type==='Desktop'&&r.Width===20)||(type==='Response'&&r.Width===11)));
          const v=r.Values;
          list(v,columns.length,columns.length);
          const n=Array(columns.length).fill(null);
          for(let i=0;i<width;i++){
            const msg=type==='Events'&&i===4;
            textOk(v[i],msg?32767:1024,msg);
            check((chars+=v[i].length)<=16777216&&(i<r.Width||v[i]===''));
            if(units[i]==='-')continue;
            n[i]=read(v[i],type==='Cpu'&&(i===3||i===4||i>=13));
            if(units[i]==='count'&&n[i]!==null)integer(n[i],99999999999999n*scale);
          }
          if(timed)validClock(v[0],true);
          if(r.Marker!==null){
            check(type==='Cpu'&&typeof r.Marker==='string');
            const started=/^# start ([0-9-]{10}T[0-9:]{8})  interval [1-9][0-9]{0,5}s$/.exec(r.Marker);
            check(started);
            validClock(started[1].replace('T',' '));
          }
          let punctuation=r.Width+(r.Marker===null?0:r.Marker.length+1);
          for(let j=0;j<r.Width;j++){
            const cell=v[j];
            if(/[",\r\n]/.test(cell))punctuation+=2+cell.split('"').length-1;
            csvChars+=cell.length;
            csvUtf8+=/^[\x00-\x7f]*$/.test(cell)?cell.length:encoder.encode(cell).length;
          }
          csvUtf8+=punctuation;csvChars+=punctuation;
          check(s.Bytes>=csvUtf8||(s.Bytes%2===0&&s.Bytes>=2+csvChars*2));
          const reason=!old?'First record':r.Marker?'Session marker':!timed?null:
            type==='Memory'&&v[2]!==old[2]?'Boot changed':
            (type==='Memory'&&v[3]!==old[3])||(type==='Pool'&&v[2]!==old[2])?'Build changed':
            type==='Desktop'&&(v[1]!==old[1]||less(n[2],desktopHours))?'Desktop process changed':
            (type==='Desktop'&&less(n[3],osHours))||(['Pool','Memory'].includes(type)&&less(n[1],osHours))?'Uptime decreased':
            fixedTime(v[0])<fixedTime(old[0])||(fixedTime(v[0])===fixedTime(old[0])&&type!=='Pool')?'Clock did not advance':null;
          if(reason){
            series.clear();summaries.clear();segment++;osHours=desktopHours=null;
            window={SourceId:s.Id,Segment:segment,Boundary:reason,FirstRecord:record,FirstLabel:timed?v[0]:null,Flagged:0};
            windows.push(window);check(windows.length<=t.Windows.length);
          }
          window.LastRecord=record;window.LastLabel=timed?v[0]:null;
          check(r.SourceId===s.Id&&r.Record===record&&r.Segment===segment);
          const group=(Kind,Identity,Detail,value,Unit)=>{
            const key=JSON.stringify([Kind,Identity,Detail]);
            if(!summaries.has(key)){
              const g={SourceId:s.Id,Segment:segment,Kind,Identity,Detail,Unit,Count:0,Measured:0,FirstRecord:record,Total:null,Peak:null};
              groups.push(g);check(groups.length<=t.Groups.length);
              summaries.set(key,g);
            }
            const g=summaries.get(key);
            g.LastRecord=record;g.Count++;
            if(value!==null){
              g.Measured++;
              g.Total=(g.Total??0n)+value;
              if(g.Peak===null||value>g.Peak)g.Peak=value;
            }
          };
          const review=[];
          const available=v=>{if(less(v,low))review.push('Low available memory');};
          if(type==='Memory'){
            if(!notAvailable(v[2]))validClock(v[2]);
            if(n[13]>0n)n[26]=times(n[12],pct,n[13]);
            n[27]=diff(n[13],n[12]);
            n[28]=diff(sum(n[7],n[8],n[9],n[10]),n[11]);
            available(n[11]);
            if(n[13]>0n&&n[12]!==null&&n[12]*100n>=n[13]*high)review.push('High commit');
            if(n[28]<-3n*scale||n[28]>3n*scale)review.push('Page state mismatch');
            if(n[28]===null||n[26]===null)review.push('Incomplete memory readings');
            if(!reason&&!notAvailable(v[25])&&!notAvailable(old[25])&&v[25]!==old[25])review.push('Page file list changed');
          }else if(type==='Response'){
            const probes=integer(n[1]);
            integer(n[2],probes);integer(n[3]);check(n[10]<=pct);
            let last=null;
            for(let i=4;i<=7;i++){
              check(!less(n[i],last)&&(probes>0n||!(n[i]>0n)));
              if(n[i]!==null)last=n[i];
              if(!probes)n[i]=null;
            }
            if(!probes)review.push('No foreground probes');
            else {
              n[14]=times(n[2],pct,probes);
              if(n[2]>0n)review.push('Unanswered probes');
              if(n[9]===scale&&!notAvailable(v[8])&&v[8]!=='-'&&v[8]!=='?')
                group('Foreground windows',v[8],'Single foreground name',n[2],'unanswered probes');
              else group('Foreground windows','Unattributed',n[9]>scale?'Multiple foreground names':'Unknown foreground',n[2],'unanswered probes');
            }
            available(n[12]);
          }else if(type==='Desktop'){
            integer(read(v[1]));
            if(!notAvailable(v[5]))integer(read(v[5]));
            if(n[19]!==null)integer(n[19],scale);
            check(!less(n[9],n[8]));
            n[22]=times(n[4],1n,100n);
          }else if(type==='Cpu'){
            check(n[1]<=pct);
            if(n[4]===-scale)n[4]=null;
            else check(n[4]>=0n);
            const top=new Set();
            let ended=false;
            for(let i=12;i<24;i+=2){
              if(v[i]===''&&v[i+1]===''){ended=true;continue;}
              check(!ended&&v[i]!==''&&n[i+1]!==null&&!top.has(v[i]));
              top.add(v[i]);
              group('Top process observations',v[i],null,n[i+1],'%/core');
            }
            if(cpu){
              n[24]=times(n[1],cpu,100n);
              if(n[1]!==null&&n[3]!==null)n[25]=divide(n[1]*cpu-100n*n[3],100n);
              n[27]=times(n[6],cpu,16n);n[28]=times(n[7],cpu,16n);
            }
            n[26]=diff(n[2],n[3]);
            if(n[3]<0n)review.push('Negative accounted CPU');
          }else if(type==='Pool'){
            check(/^[0-9A-Fa-f]{8}$/.test(v[4]));
            const bytes=v[4].match(/../g).reverse().map(x=>parseInt(x,16));
            check(v[3]===bytes.map(x=>x>=32&&x<127?String.fromCharCode(x):'.').join(''));
            if(reason||fixedTime(v[0])!==fixedTime(old[0]))parallel.clear();
            const id=v[4].toUpperCase();
            check(!parallel.has(id));parallel.add(id);
            n[16]=sum(n[5],n[6]);
            n[17]=alloc(v[7]);n[18]=alloc(v[8]);
            if(n[17]===null)missing++;if(n[18]===null)missing++;
            available(n[14]);
          }else if(type==='Processes'){
            const id=integer(read(v[1]));
            check(v[0].trim()&&!processes.has(id));processes.add(id);
            n[7]=times(n[2],1n,100n);
            group('Process private memory',v[0],null,n[3],'MiB');
          }else{
            check(v[2].trim());
            const id=integer(read(v[1]),65535n*scale);
            group('Event provider and ID',v[2],print(id),scale,'events');
          }
          check(r.Review===review.join(', '));
          if(review.length){flags++;window.Flagged++;}
          const Identity=type==='Pool'?v[4].toUpperCase():null;
          if(!series.has(Identity)){
            const counters=[];
            for(let i=0;i<units.length;i++){
              if(units[i]==='-')continue;
              const a={SourceId:s.Id,Segment:segment,Identity,Metric:columns[i],Unit:units[i],Count:0,Missing:0,
                FirstRecord:0,LastRecord:0,MinimumRecord:0,MaximumRecord:0,First:null,Last:null,Minimum:null,Maximum:null,Mean:null,Change:null};
              counters[i]=a;trends.push(a);check(trends.length<=t.Trends.length);
            }
            series.set(Identity,counters);
          }
          const counters=series.get(Identity);
          for(let i=0;i<n.length;i++){
            const metric=counters[i],z=n[i];
            if(i>=width)check(v[i]===(print(z)??''));
            if(!metric)continue;
            if(z===null){metric.Missing++;if(i<width)missing++;continue;}
            if(!metric.Count){metric.First=z;metric.FirstRecord=record;}
            if(!metric.Count||z<metric.Minimum){metric.Minimum=z;metric.MinimumRecord=record;}
            if(!metric.Count||z>metric.Maximum){metric.Maximum=z;metric.MaximumRecord=record;}
            metric.Last=z;metric.LastRecord=record;
            metric.Count++;metric.Mean=(metric.Mean??0n)+z;
          }
          old=v;
          if(type==='Desktop'){osHours=n[3]??osHours;desktopHours=n[2]??desktopHours;}
          else if(type==='Memory'||type==='Pool')osHours=n[1]??osHours;
        }
        check(s.Segments===segment&&s.Flagged===flags&&s.Missing===missing);
      }
      check(index===t.Readings.length&&windows.length===t.Windows.length&&
        groups.length===t.Groups.length&&trends.length===t.Trends.length);
      windows.forEach((v,i)=>same(t.Windows[i],v));
      groups.forEach((v,i)=>same(t.Groups[i],{...v,Peak:print(v.Peak),Total:print(v.Total)}));
      trends.forEach((v,i)=>{
        if(v.Count)v.Mean=divide(v.Mean,BigInt(v.Count));
        if(v.Count>1&&t.Sources[v.SourceId-1].Format!=='Processes')v.Change=v.Last-v.First;
        for(const key of ['Mean','Minimum','Maximum','Change','First','Last'])v[key]=print(v[key]);
        same(t.Trends[i],v);
      });
      return true;
    } catch {return false;}
  }

  function stationToken(key,token) {
    if(/^(?:schemaVersion|sampleIntervalSeconds|logicalProcessors|recordingStartUnixMs|version|record|processAtMs|memoryAtMs|atMs|cores|processPairs|processGaps|instanceStarts|instanceStops|reusedIds|cpuResets|ioResets|count)$/i.test(key))
      return /^\d+$/.test(token);
    if(!/^(?:processElapsedMs|memoryElapsedMs|processPerformanceMs|processClockDriftMs|memoryLeadBeforeMs|memoryLeadMs|memoryClockOffsetMs|counterElapsedMs|memoryOffsetMinutes)$/i.test(key))return true;
    const [digits,exp]=token.replace(/^-/,'').toLowerCase().split('e');
    const parts=digits.split('.'),exponent=Number(exp||0);
    if(!Number.isInteger(exponent)||Math.abs(exponent)>1000)return false;
    const significant=parts.join('').replace(/^0+/,'');
    if(!significant)return true;
    const power=exponent-(parts[1]?.length||0)+(key==='memoryoffsetminutes'?0:4);
    return power>=0||significant.length> -power&&/^0+$/.test(significant.slice(power));
  }

  function stationMembers(s,details) {
    const require=v=>{if(!v)throw Error('Station family');};
    const uint=n=>Number.isSafeInteger(n)&&n>=0&&n<=2147483647;
    const metric=(v,max=Number.MAX_VALUE)=>v===null||(Number.isFinite(v)&&v>=0&&v<=max);
    const memory=(v,privateValue)=>metric(v)&&metric(privateValue)&&(privateValue===null||v!==null&&v>=privateValue);
    const measures=(row,owned)=>metric(row.Cpu,100)&&metric(row.IoMiBs)&&
      (owned?memory(row.MiB,row.PrivateMiB):metric(row.MiB));
    require(['HostCpu','HostRam','DefenderCpu','EngineCpu','UnassignedCpu'].every(k=>metric(s[k],100))&&
      memory(s.DefenderMiB,s.DefenderPrivateMiB)&&metric(s.DefenderIoMiBs));
    require(['ProcessPairs','ProcessGaps','InstanceStarts','InstanceStops','ReusedIds','CpuResets','IoResets'].every(k=>uint(s[k])));
    const count=s.ProcessPairs+s.ProcessGaps-s.InstanceStops;
    require(count>0&&count<=99998&&s.InstanceStops<=99998&&s.IoResets<=count&&
      s.ProcessGaps>=s.InstanceStarts+s.InstanceStops+s.ReusedIds+s.CpuResets&&typeof s.CpuConflict==='boolean'&&
      (s.UnassignedCpu===null||(!s.ProcessGaps&&!s.CpuConflict&&s.HostCpu!==null)));
    require(['Processes','Groups','ObserverCpu','Top'].every(k=>Object.hasOwn(s,k)===details));
    if(!details)return 0;
    require(metric(s.ObserverCpu,100)&&Array.isArray(s.Groups)&&Array.isArray(s.Top)&&s.Top.length<=5&&
      Array.isArray(s.Processes)&&s.Processes.length>0&&s.Processes.length<=count);
    const groups=new Map(),families=new Map(),parts=new Map(),identities=new Map();
    const id=row=>{
      require(typeof row.Name==='string'&&row.Name.length<=4096&&row.Name.trim()&&!/[\p{Cc}\p{Cs}]/u.test(row.Name));
      // OrdinalIgnoreCase never expands a character into multiple letters.
      const name=/^[\x00-\x7f]*$/.test(row.Name)?row.Name.toUpperCase():Array.from(row.Name,c=>{
        const upper=c.toUpperCase();
        return c==='\u0131'||Array.from(upper).length!==1?c:upper;
      }).join('');
      return row.Group+'|'+name;
    };
    let total=0;
    for(const g of s.Groups) {
      require(['Defender','FSLogix','Citrix','Office','Browsers','Windows','Other'].includes(g.Group)&&!groups.has(g.Group)&&
        uint(g.Count)&&g.Count&&g.Count<=count&&measures(g,true));
      groups.set(g.Group,g.Count);parts.set(g.Group,[]);
      total+=g.Count;
    }
    require(total===count);
    for(const row of s.Processes) {
      const key=id(row);
      require(measures(row,true)&&uint(row.Count)&&row.Count&&groups.get(row.Group)>=row.Count&&!families.has(key));
      groups.set(row.Group,groups.get(row.Group)-row.Count);
      families.set(key,row.Count);parts.get(row.Group).push(row);identities.set(key,row);
    }
    for(const remaining of groups.values())require(!remaining);
    const keys=['Cpu','MiB','PrivateMiB','IoMiBs'];
    for(const g of s.Groups) {
      const members=parts.get(g.Group);
      for(const field of keys){
        if(g[field]===null)continue;
        let sum=0;
        for(const row of members){require(row[field]!==null);sum+=row[field];}
        const tolerance=members.length===1?0:(members.length+1)*.0005+Math.max(1,sum)*1e-12;
        require(Number.isFinite(sum)&&Math.abs(sum-g[field])<=tolerance);
      }
    }
    for(const row of s.Top) {
      const key=id(row);
      require(measures(row,false)&&row.Cpu!==null&&families.get(key)>0);
      families.set(key,families.get(key)-1);
      const family=identities.get(key);
      for(const field of ['Cpu','MiB','IoMiBs']){
        if(family[field]===null)continue;
        const epsilon=(field==='Cpu'?.0055:.0005)+Math.max(family[field],1)*1e-12;
        require(row[field]!==null&&row[field]-family[field]<=epsilon&&
          (family.Count!==1||family[field]-row[field]<=epsilon));
      }
    }
    return s.Processes.length;
  }

  // Rebuild every displayed aggregate from the retained intervals. The
  // companion history is never reduced to chart buckets. Match Math.Round
  // on nonnegative counters, including midpoint ties to an even digit.
  function stationReview(r) {
    const m=r.ReportMetadata,samples=r.ResourceSamples;
    const round=(n,scale=1000)=>{
      if(n>=1e16)return n;
      const x=n*scale,b=Math.floor(x);
      return (x-b===0.5?b+b%2:Math.round(x))/scale;
    };
    const equals=(a,b)=>{
      if(a===b)return true;
      if(!a||!b||typeof a!=='object'||typeof b!=='object'||Array.isArray(a)!==Array.isArray(b))return false;
      const keys=Object.keys(a);
      return keys.length===Object.keys(b).length&&keys.every(k=>Object.hasOwn(b,k)&&equals(a[k],b[k]));
    };
    const summary=(rows,keys,seed)=>{
      for(const k of keys) {
        const series=rows.map(s=>s[k]).filter(n=>n!==null);
        seed[k+'Samples']=series.length;
        seed[k+'Mean']=series.length?round(series.reduce((a,b)=>a+b,0)/series.length):null;
        seed[k+'Peak']=series.length?round(Math.max(...series)):null;
      }
      return seed;
    };
    const count=samples.length,first=samples[0].AtMs,last=samples.at(-1).AtMs;
    const generated=new Date(last).toISOString().slice(0,19).replace('T',' ')+' UTC';
    if(m.RecordDuration!==Math.max(1,(last-first)/1000)||m.GeneratedAt!==generated)return false;
    const totals=summary(samples,['DefenderCpu','EngineCpu','DefenderMiB','DefenderIoMiBs','HostCpu','HostRam'],{Count:count});
    if(!equals(totals,r.ResourceSummary))return false;
    const groups=new Map(),windows=[],cpu=[];
    let active=null,peak=null,gaps=0,above=0,elapsed=0;
    for(const [i,s] of samples.entries()){
      elapsed+=Math.max(Math.round(s.CounterElapsedMs*10000),m.SampleIntervalSeconds*10000000);
      for(const g of s.Groups||[]){
        if(!groups.has(g.Group))groups.set(g.Group,[]);
        groups.get(g.Group).push(g);
      }
      if(i&&s.AtMs-samples[i-1].AtMs>1500*m.SampleIntervalSeconds){gaps++;active=null;}
      if(s.DefenderCpu!==null) {
        cpu.push(s.DefenderCpu);
        if(peak===null||peak.DefenderCpu<s.DefenderCpu)peak=s;
      }
      if(s.DefenderCpu===null||s.DefenderCpu<30){active=null;continue;}
      above++;
      if(!active){active={start:s.AtMs,total:0,count:0,peak:s};windows.push(active);}
      active.end=s.AtMs;active.total+=s.DefenderCpu;active.count++;
      if(s.DefenderCpu>active.peak.DefenderCpu)active.peak=s;
    }
    const selected=windows.sort((a,b)=>b.peak.DefenderCpu-a.peak.DefenderCpu||a.start-b.start).slice(0,250).map(w=>({
      StartMs:w.start,EndMs:w.end,SpanMs:w.end-w.start,Readings:w.count,MeanCpu:round(w.total/w.count),
      PeakCpu:w.peak.DefenderCpu,PeakAtMs:w.peak.AtMs,HostAtPeak:w.peak.HostCpu,EngineAtPeak:w.peak.EngineCpu,
      MiBAtPeak:w.peak.DefenderMiB,IoAtPeak:w.peak.DefenderIoMiBs
    }));
    cpu.sort((a,b)=>a-b);
    const quantile=q=>cpu.length?round(cpu[Math.ceil(cpu.length*q)-1]):null;
    const activity={
      FirstMs:first,LastMs:last,PeakAtMs:peak?.AtMs??null,Threshold:30,Readings:count,CpuReadings:cpu.length,AboveCount:above,
      CpuP50:quantile(.5),CpuP95:quantile(.95),Sessions:1,Gaps:gaps,OutOfOrder:0,MissingCpu:count-cpu.length,Malformed:0,
      UnknownCadence:0,WindowCount:windows.length,RepeatedWindows:windows.filter(w=>w.count>1).length,
      OmittedWindows:windows.length-selected.length,Windows:selected,
      Groups:[...groups.keys()].sort().map(k=>summary(groups.get(k),['Cpu','MiB','IoMiBs'],{Group:k}))
    };
    if(!equals(activity,r.ResourceActivity))return false;
    const coverage=Math.min(100,100*cpu.length/Math.max(1,elapsed/1e7/m.SampleIntervalSeconds));
    const status=cpu.length<3||coverage<70?'Unknown':totals.DefenderCpuMean>=15||totals.DefenderCpuPeak>=30?'Elevated':'Below threshold';
    return equals({Status:status,CoveragePct:round(coverage,10),CoverageMet:coverage>=70,MeanThreshold:15,PeakThreshold:30,
      MinimumTargetShare:20,MinimumTargetMs:2000},r.ResourcePressure);
  }

  function validStationTiming(r) {
    try {
      const t=r.StationTiming,m=r.ReportMetadata,samples=r.ResourceSamples;
      const check=v=>{if(!v)throw Error('Station interval');};
      const integer=(n,max,min=0)=>Number.isSafeInteger(n)&&n>=min&&n<=max;
      const ticks=(n,limit=36000000000,min=0)=>{
        const v=Math.round(10000*n);
        check(integer(v,limit,min)&&v/10000===n);
        return v;
      };
      check(m.Kind==='WorkstationHistory'&&m.SchemaVersion===3&&m.PrivateOutput===true&&integer(m.LogicalProcessors,4096,1)&&
        integer(m.SampleIntervalSeconds,300,1)&&Array.isArray(r.PerformanceImpactTable)&&!r.PerformanceImpactTable.length);
      check(t.Version===1&&typeof t.MemorySha256==='string'&&/^[A-F0-9]{64}$/.test(t.MemorySha256)&&typeof t.ProcessDetails==='boolean');
      check(Array.isArray(t.Frames)&&integer(t.Frames.length,600,2)&&Array.isArray(samples)&&samples.length===t.Frames.length);
      let total=0,residual=0,low=0,high=0;
      t.Frames.forEach((f,i)=>{
        const p=t.Frames[i-1],s=samples[i],end=f.ProcessAtMs;
        const span=ticks(f.ProcessElapsedMs),period=ticks(f.ProcessPerformanceMs),memory=ticks(f.MemoryElapsedMs);
        const lead=ticks(f.MemoryLeadMs,50000000),before=ticks(f.MemoryLeadBeforeMs,50000000);
        const drift=ticks(f.ProcessClockDriftMs,36000000000,-36000000000);
        if(f.MemoryClockOffsetMs!==null)ticks(f.MemoryClockOffsetMs,Number.MAX_SAFE_INTEGER,-Number.MAX_SAFE_INTEGER);
        check(integer(end,253402300799999)&&integer(f.MemoryAtMs,253402300799999)&&integer(f.MemoryOffsetMinutes,840,-840));
        check(f.Record===i+1&&s.AtMs===end&&s.CounterSource==='Windows process deltas'&&s.Cores===m.LogicalProcessors&&
          ticks(s.CounterElapsedMs)===span&&span>=10000&&memory>=10000&&period>lead&&
          Math.abs((end-f.MemoryAtMs)*10000-lead)<10000&&span-period===drift&&Math.abs(drift)<=Math.max(20000,span/100)+1&&
          Math.abs(period-memory+before-lead)<=2);
        check(i?before===ticks(p.MemoryLeadMs)&&p.ProcessAtMs<end&&Math.abs((end-p.ProcessAtMs)*10000-span)<10000:
          end===m.RecordingStartUnixMs);
        if(i)residual+=span-(end-p.ProcessAtMs)*10000;
        const aligned=residual+(end-f.MemoryAtMs)*10000-lead;
        low=Math.min(low,residual,aligned);high=Math.max(high,residual,aligned);
        check(high-low<10000);
        total+=stationMembers(s,t.ProcessDetails);
        check(total<=100000);
      });
      return stationReview(r);
    } catch {return false;}
  }

  function stationAlignment(report,selectSample) {
    const t=report.StationTiming;
    const matches=[];
    const stamp=at=>new Date(at).toISOString().replace('T',' ').slice(0,23);
    for(const other of reports) {
      const w=other.Workstation;
      if(!w||w.LogicalProcessors!==report.ReportMetadata.LogicalProcessors)continue;
      const source=arr(w.Sources).find(s=>s.Format==='Memory'&&s.Sha256===t.MemorySha256&&s.Records===t.Frames.length);
      if(!source||!validWorkstation(other))continue;
      const values=w.Readings.filter(r=>r.SourceId===source.Id);
      if(t.Frames.every((f,i)=>values[i]?.Record===f.Record&&values[i].Values[0]===stamp(f.MemoryAtMs+60000*f.MemoryOffsetMinutes)))
        matches.push(values);
    }
    const memory=matches.length===1?matches[0]:null;
    const rows=t.Frames.map((f,i)=>({f,s:report.ResourceSamples[i],row:memory?.[i]}));
    const ms=n=>number(n)==null?'—':fmt(n,4)+' ms';
    const memoryField=(title,i)=>{
      const field=col(title,r=>r.row?.Values[i]||'',v=>text(v||'—'),true);
      field.sortValue=r=>{const v=r.row?.Values[i];return !v||v==='na'?null:Number(v);};
      return field;
    };
    const inspect=({f,s,row})=>{
      const at=stamp(f.ProcessAtMs)+' UTC';
      detail('Counter pair #'+f.Record,
        group('Process counters',descriptions([
          ['Recorded at',at],['CPU interval',ms(f.ProcessElapsedMs)],['Performance timer',ms(f.ProcessPerformanceMs)],
          ['Clock difference',ms(f.ProcessClockDriftMs)],['Process pairs',fmt(s.ProcessPairs)],['Unmatched',fmt(s.ProcessGaps)],
          ['CPU check',s.CpuConflict?'CPU counters disagree':s.HostCpu===null?'Host CPU unavailable':'No conflict reported']
        ])),
        group('Memory counters',descriptions([
          ['Aligned at',stamp(f.MemoryAtMs)+' UTC'],['Memory interval',ms(f.MemoryElapsedMs)],
          ['Memory lead',ms(f.MemoryLeadMs)],['Previous lead',ms(f.MemoryLeadBeforeMs)],['Provider clock offset',ms(f.MemoryClockOffsetMs)],
          ['CSV record',fmt(f.Record)],['Memory SHA-256',t.MemorySha256]
        ])),
        row?group('Pressure at this reading',descriptions([
          ['Source time',row.Values[0]],['Available MiB',row.Values[11]],['Commit %',row.Values[26]||'—'],
          ['Headroom MiB',row.Values[27]||'—'],['Pages in/s',row.Values[23]],['Pages out/s',row.Values[24]],['Review',row.Review||'No flags']
        ])):null,
        hint('The performance timer locates the memory sample relative to the process clock. The recorded provider offset is kept for comparison only.'),
        button('Inspect this sample',()=>{dialog.close();selectSample(f.ProcessAtMs);},'','activity'));
    };
    const columns=[openCol('Sample',r=>'#'+r.f.Record,inspect),col('Process UTC',r=>stamp(r.f.ProcessAtMs)),
      numCol('Host CPU %',r=>r.s.HostCpu),numCol('Defender CPU %',r=>r.s.DefenderCpu)];
    if(memory)columns.push(memoryField('Available MiB',11),memoryField('Commit %',26),col('Review',r=>r.row.Review));
    columns.push(col('CPU check',r=>r.s.CpuConflict?'Conflict':r.s.HostCpu===null?'Unknown':'No conflict'),
      numCol('Process gaps',r=>r.s.ProcessGaps));
    columns.push(numCol('Memory lead ms',r=>r.f.MemoryLeadMs),numCol('Clock difference ms',r=>r.f.ProcessClockDriftMs),
      col('Memory UTC',r=>stamp(r.f.MemoryAtMs)),numCol('Memory interval ms',r=>r.f.MemoryElapsedMs),
      numCol('Process interval ms',r=>r.f.ProcessElapsedMs),numCol('Process timer ms',r=>r.f.ProcessPerformanceMs),
      numCol('Previous lead ms',r=>r.f.MemoryLeadBeforeMs),numCol('Provider offset ms',r=>r.f.MemoryClockOffsetMs));
    const conflicts=rows.filter(r=>r.s.CpuConflict).length;
    if(conflicts)main.append(notice('CPU counters disagree in '+fmt(conflicts)+(conflicts===1?' interval.':' intervals.')+
      ' The reported processes exceeded the available CPU time. Unassigned CPU is unavailable for those readings.'));
    main.append(grid('Counter alignment',rows,columns,{size:6,sub:memory?
      'Matched by memory CSV digest, record and local clock. Each pair covers overlapping intervals. Timing alone cannot establish cause.':
      matches.length?'Multiple matching sources. Open one workstation report with this history.':
      'Open the matching workstation report with this history to see memory pressure alongside CPU.'}));
  }

  function showWorkstation(report) {
    if(!validWorkstation(report)){
      main.append(notice('Invalid workstation report. Check original values, segment boundaries and calculated totals.','bad'));
      return;
    }
    const t=report.Workstation;
    const descriptionsBySource={
      Memory:'Available memory below '+fmt(t.AvailableWarningMiB)+' MiB and commit at or above '+fmt(t.CommitWarningPercent)+'% are flagged. The page balance checks standby plus free pages against available memory.',
      Response:'Latency percentiles describe separate foreground windows. Windows with no probes contribute no latency measurements. Unanswered probes in mixed windows stay unattributed.',
      Desktop:'Process and thread CPU use one logical processor as 100%. A new desktop process starts a separate segment. Global window counts do not measure composition cost.',
      Cpu:(t.LogicalProcessors?fmt(t.LogicalProcessors)+' logical processors supplied.':'Processor count unknown. Capacity-adjusted rates are blank.')+
        ' The source scales busy, DPC and interrupt rates to 16 processors. Gaps subtract accounted process cores. A gap alone does not establish a cause.',
      Pool:'Allocation tags use all four bytes. Missing tags may be outside the saved ranking. Global memory totals repeat across tags and must not be added.',
      Processes:'Snapshot in file order. CPU uses one logical processor as 100%. A shared process name may represent unrelated applications.',
      Events:'Event times retain the original date format. Provider and event ID summaries count occurrences in this export only.'
    };
    const focus={Memory:'avail_mb',Response:'p99_ms',Desktop:'private_mb',Cpu:t.LogicalProcessors?'host_gap_cores':'source_gap_cores',Pool:'tag_kb'};
    const spotlight={
      Memory:['time','avail_mb','commit_pct','headroom_mb','np_mb','pgin_s'],Response:['time','probes','hung','p99_ms','fg_proc','availmb'],
      Desktop:['time','dwm_pid','cpu_pct','private_mb','gpu_local_mb','ms_per_pass'],Cpu:['time','machine_pct','acct_cores','host_busy_cores','host_gap_cores','source_gap_cores'],
      Pool:['time','tag','tag_hex','paged_kb','np_kb','tag_kb'],Processes:['Name','ProcId','CpuPct','PrivMB','WsMB'],Events:['TimeCreated','Id','ProviderName','LevelDisplayName']
    };
    const label=s=>s.Id+' · '+s.Format+' · '+s.FileName;
    const recordNumber=r=>r.SourceId+'.'+r.Segment;
    const tabs=['Readings','Trends','Groups','Segments','Sources'];
    const holder=el('div','review-target batch-panels'),cards=el('div','metrics breakdown-metrics');
    const chart=el('div','station-plot'),controls=el('div','station-controls'),help=hint(''),tools=el('div','station-tools');
    const nav=el('div','review-nav'),target=el('div','review-target');
    let source=1,segment=1,metric,tagId,view='Readings',table;
    const sourcePicker=select('Workstation source',t.Sources.map(s=>[s.Id,label(s)]),1,v=>choose(Number(v),1));
    const pickRecord=(id,record)=>t.Readings.find(row=>row.SourceId===id&&row.Record===record);
    function inspect(row){
      const s=t.Sources[row.SourceId-1],form=stationLayouts[s.Format];
      const fields=s.Columns.map((key,i)=>[key+(form.units[i]!=='-'?' · '+form.units[i]:''),row.Values[i]]);
      detail(s.Format+' · record '+row.Record,
        group('Source',descriptions([['File',label(s)],['Segment',row.Segment],['Reason to review',row.Review],['Session marker',row.Marker]])),
        group('Recorded columns',descriptions(fields.slice(0,row.Width))),
        fields.length>form.width?group('Calculated values',descriptions(fields.slice(form.width))):null,
        hint('Time labels stay in the source clock. Empty cells and unavailable counters have no assumed value.'));
    }
    function inspectTrend(item){
      const fields=[['First','FirstRecord'],['Last','LastRecord'],['Minimum','MinimumRecord'],['Maximum','MaximumRecord']];
      const links=el('div','station-controls');
      for(const [role,key] of fields)if(item[key])links.append(button(role+' · #'+item[key],()=>inspect(pickRecord(item.SourceId,item[key]))));
      detail(item.Metric,group('Segment '+recordNumber(item),descriptions([
        ['Tag bytes',item.Identity],['Measured',item.Count],['Missing',item.Missing],
        ...fields.map(([name])=>[name,item[name]==null?null:item[name]+' '+item.Unit]),
        ['Mean',item.Mean],['Change',item.Change]])),links,hint('The mean gives equal weight to each measured row. Change uses the last minus the first measured value in this segment.'));
    }
    function choose(id,n){
      source=id;sourcePicker.value=String(id);segment=n;metric=null;tagId=null;view='Readings';
      render();
    }
    const decimal=(title,key)=>col(title,key,v=>text(v),true);
    function renderChart(s,rows,trends) {
      chart.replaceChildren();tools.replaceChildren();
      const distinct=[...new Set(trends.map(t=>t.Metric))];
      if(!segment||!focus[s.Format]||!distinct.length){
        chart.hidden=true;
        return;
      }
      chart.hidden=false;
      if(!distinct.includes(metric))metric=focus[s.Format];
      const ids=[...new Set(trends.map(t=>t.Identity))];
      if(!ids.includes(tagId))tagId=ids[0];
      if(ids.length>1)tools.append(select('Allocation tag',ids.map(id=>[id,id]),tagId,value=>{tagId=value;renderChart(s,rows,trends);}));
      tools.append(select('Workstation metric',distinct.map(name=>[name,name]),metric,value=>{metric=value;renderChart(s,rows,trends);}));
      const active=trends.find(item=>item.Identity===tagId&&item.Metric===metric);
      const column=s.Columns.indexOf(metric);
      const sample=tagId===null?rows:rows.filter(r=>r.Values[4].toUpperCase()===tagId);
      const summary=fmt(active.Count)+' measured · '+fmt(active.Missing)+' missing · '+active.Unit;
      const names={avail_mb:'Available memory',commit_pct:'Commit charge',headroom_mb:'Commit headroom',page_balance_mb:'Page balance',
        p99_ms:'99th percentile latency',p90_ms:'90th percentile latency',p50_ms:'Median latency',private_mb:'Private memory',
        host_gap_cores:'Unaccounted CPU',source_gap_cores:'Original CPU gap',tag_kb:'Allocation size',np_mb:'Nonpaged pool'};
      const title=head((names[metric]||metric)+(tagId?' · '+tagId:''),summary,tools);
      if(!active.Count){chart.append(panel(title,body(hint('No measured values for this counter.'))));return;}
      const lo=Number(active.Minimum),hi=Number(active.Maximum),span=hi-lo;
      const level=y=>span?100-80*(Number(y)-lo)/span:60;
      const picture=svg('svg',{viewBox:'0 0 820 121',class:'station-chart',role:'img','aria-label':metric+' by record order. '+summary});
      for(const y of [20,60,100])picture.append(svg('line',{x1:0,x2:820,y1:y,y2:y,stroke:'var(--border)'}));
      // Large files use a min/max range per bucket. No connection across gaps.
      const stride=Math.ceil(sample.length/260);
      for(let start=0;start<sample.length;start+=stride){
        let low=Infinity,high=-Infinity,measured=0;
        const end=Math.min(start+stride,sample.length);
        for(let i=start;i<end;i++){
          const v=sample[i].Values,z=v[column];
          if(z===''||z==='na'||(s.Format==='Response'&&column>=4&&column<=7&&!Number(v[1]))||
              (s.Format==='Cpu'&&column===4&&Number(z)===-1))continue;
          low=Math.min(low,Number(z));high=Math.max(high,Number(z));measured++;
        }
        const x=6+808*((start+end)/2)/sample.length;
        if(!measured){
          picture.append(svg('path',{d:'M'+(x-3)+' 113h6',stroke:'var(--muted)','stroke-width':3}));
          if(sample.length<=6){
            const label=svg('text',{x,y:101,'text-anchor':'middle',fill:'var(--muted)'});
            label.textContent='Missing';picture.append(label);
          }
          continue;
        }
        const y=level(high),bottom=level(low);
        const item=svg('g',{}),title=svg('title',{});
        title.textContent='Record '+sample[start].Record+(stride>1?'–'+sample[end-1].Record:'')+' · '+low+(low!==high?' to '+high:'')+' '+active.Unit;
        item.append(title,svg('line',{x1:x,x2:x,y1:y,y2:bottom,stroke:'var(--c1)','stroke-width':2}),
          svg('circle',{cx:x,cy:y,r:stride===1&&sample.length<100?4:2,fill:'var(--c1)'}));
        if(sample.length<=6){
          const label=svg('text',{x,y:y<33?y+22:y-12,'text-anchor':'middle',fill:'var(--ink)'});
          label.textContent=fmt(high,3);
          item.append(label);
        }
        picture.append(item);
      }
      const show=(name,value,id)=>button(name+' '+value+' '+active.Unit+' · #'+id,()=>inspect(pickRecord(s.Id,id)),'link');
      const extrema=el('div','station-controls',
        show('Minimum',active.Minimum,active.MinimumRecord),show('Maximum',active.Maximum,active.MaximumRecord),
        button('View trend',()=>inspectTrend(active),'link'));
      const note=stride===1?'One point per measured record. Lower ticks mark gaps.':'Each mark spans the minimum and maximum of up to '+stride+' records.';
      chart.append(panel(title,body(picture,extrema,hint('Record order, from #'+sample[0].Record+' to #'+sample.at(-1).Record+'. '+note+' Table filters leave this segment unchanged.'))));
    }
    function render(){
      table?.dispose?.();
      const s=t.Sources[source-1],form=stationLayouts[s.Format];
      const windows=t.Windows.filter(w=>w.SourceId===source);
      const current=x=>x.SourceId===source&&(!segment||x.Segment===segment);
      const rows=t.Readings.filter(current),trends=t.Trends.filter(current),groups=t.Groups.filter(current);
      const period=windows[segment-1];
      const selectWindow=select('Workstation segment',[
        ...(windows.length>1?[[0,'All segments']]:[]),
        ...windows.map(w=>[w.Segment,'Segment '+w.Segment+' · '+w.Boundary])
      ],segment,v=>{segment=Number(v);render();});
      controls.replaceChildren(sourcePicker,selectWindow);
      const subtitle=period?.FirstLabel?period.FirstLabel+
        (period.LastLabel===period.FirstLabel?'':(' – '+(period.FirstLabel.slice(0,10)===period.LastLabel.slice(0,10)?period.LastLabel.slice(11):period.LastLabel))):'Original file order';
      cards.replaceChildren(
        kpi('Source',s.Format,fmt(source)+' of '+fmt(t.Sources.length)+' files','device'),
        kpi('Records',fmt(rows.length),subtitle,'activity'),
        kpi('Flagged',fmt(rows.filter(r=>r.Review).length),'Records for review','alert','purple'),
        kpi('Segments',segment?fmt(segment)+' / '+fmt(s.Segments):fmt(s.Segments),period?.Boundary||'All segments','timing'));
      const names=tabs.filter(v=>v==='Groups'?groups.length:v==='Trends'?trends.length:true);
      if(!names.includes(view))view='Readings';
      nav.replaceChildren(segments('Workstation views',names,view,v=>{view=v;render();}));
      help.textContent=descriptionsBySource[s.Format];
      renderChart(s,rows,trends);
      if(view==='Readings'){
        const columns=s.Columns.map((key,i)=>{
          const numeric=form.units[i]!=='-'||s.Format==='Pool'&&(i===7||i===8);
          const field=col(key,row=>row.Values[i],v=>text(v),numeric);
          if(numeric)field.sortValue=row=>{
            const v=row.Values[i];
            if(v===''||v==='na'||(s.Format==='Response'&&i>=4&&i<=7&&Number(row.Values[1])===0)||
                (s.Format==='Cpu'&&i===4&&Number(v)===-1))return null;
            return Number(v);
          };
          return field;
        });
        const id=col('Record','Record',(v,row)=>button('#'+v,()=>inspect(row),'link'),true);
        const lead=[numCol('SourceId','SourceId'),id,numCol('Segment','Segment'),numCol('Width','Width'),
          col('Marker','Marker'),col('Review','Review',v=>v?tag(v,'warn'):'—')];
        table=grid('Workstation readings',rows,[...lead,...columns],{
          sub:'Select a record for all original and calculated fields. CSV includes hidden columns. Local clock labels carry no time zone.',
          filters:[['Screening result',r=>r.Review?'Flagged':'Other',null,['Flagged','Other']]],
          columnsLabel:'Reading columns',columnSets:{Summary:['Record','Segment','Review',...spotlight[s.Format]],
            Original:['Record','Segment',...s.Columns.slice(0,form.width)],'All columns':null}});
      }else if(view==='Trends'){
        table=grid('Counter trends',trends,[openCol('Metric','Metric',inspectTrend),numCol('Segment','Segment'),col('Tag bytes','Identity'),
          col('Unit','Unit'),numCol('Measured','Count'),numCol('Missing','Missing'),decimal('Minimum','Minimum'),decimal('Maximum','Maximum'),
          decimal('Mean','Mean'),decimal('Change','Change'),decimal('First','First'),decimal('Last','Last'),numCol('First row','FirstRecord'),
          numCol('Last row','LastRecord'),numCol('Low row','MinimumRecord'),numCol('High row','MaximumRecord'),numCol('Source','SourceId')],{
          sub:'Choose a counter to inspect its high and low records. Missing measurements stay out of the arithmetic mean.',
          filters:[['Counter unit',r=>r.Unit]],columnsLabel:'Trend columns',
          columnSets:{Summary:['Metric','Segment',...(s.Format==='Pool'?['Tag bytes']:[]),'Unit','Measured','Missing','Minimum','Maximum','Mean','Change'],
            Extrema:['Metric','Segment','Tag bytes','Minimum','Low row','Maximum','High row'],'All columns':null}});
      }else if(view==='Groups'){
        table=grid('Observation groups',groups,[openCol('Identity','Identity',g=>inspect(pickRecord(g.SourceId,g.FirstRecord))),
          col('Detail','Detail'),col('Grouping','Kind'),numCol('Segment','Segment'),numCol('Records','Count'),
          numCol('Measured','Measured'),decimal('Total','Total'),decimal('Peak','Peak'),col('Unit','Unit'),
          numCol('First row','FirstRecord'),numCol('Last row','LastRecord'),numCol('Source','SourceId')],{
          sub:'Select an identity to see its first record. Totals add reported values, including repeated observations. A sum of CPU percentages is not elapsed CPU time.'});
      }else if(view==='Segments'){
        table=grid('Clock segments',t.Windows,[openCol('Source.segment',recordNumber,w=>choose(w.SourceId,w.Segment)),
          col('Format',w=>t.Sources[w.SourceId-1].Format),col('Boundary','Boundary'),numCol('First record','FirstRecord'),
          numCol('Last record','LastRecord'),numCol('Flagged','Flagged'),col('From','FirstLabel'),col('Through','LastLabel'),
          numCol('Source','SourceId'),numCol('Segment','Segment')],{sub:'All files. Choose a segment to open its records. Time labels from separate files are never aligned automatically.'});
      }else {
        table=grid('Workstation sources',t.Sources,[numCol('Source','Id'),openCol('File','FileName',f=>choose(f.Id,1)),
          col('Format','Format'),numCol('Records','Records'),numCol('Segments','Segments'),numCol('Flagged','Flagged'),
          numCol('Missing','Missing'),numCol('Bytes','Bytes'),col('SHA-256','Sha256')],{
          sub:'All files. Missing counts unavailable raw counter cells, including unfilled process rankings. Check the original bytes to verify a digest.'});
      }
      target.replaceChildren(table);
    }
    holder.append(panel(body(controls,help)),chart,nav,target);
    main.append(cards,holder);
    render();
  }
