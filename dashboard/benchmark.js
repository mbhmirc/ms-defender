  // Match CPU and RAM at their original sample clocks. Each reading can
  // account for at most one preceding interval, with no double counting.
  const hostCounters=['HostCpu','HostRam','DefenderCpu','OtherCpu','EngineCpu','DefenderMiB','DefenderIoMiBs'];
  function benchmarkWindow(report){
    const meta=report.ReportMetadata,samples=report.ResourceSamples,summary=report.ResourceSummary;
    const start=meta.RecordingStartUnixMs,seconds=meta.RecordDuration,interval=meta.SampleIntervalSeconds;
    const int=(v,lo,hi=Number.MAX_SAFE_INTEGER)=>Number.isSafeInteger(v)&&v>=lo&&v<=hi;
    const run={StartMs:null,DurationMs:null,IntervalMs:null,Readings:0,JointSamples:0,CoveragePct:null,LongestGapMs:null,
      Reasons:[],Metrics:[],Ready:false};
    if(typeof meta.PowerShellVersion!=='string'||!meta.PowerShellVersion.trim())run.Reasons.push('Missing PowerShell version.');
    if(meta.Kind!=='Benchmark'||meta.RealTimeProtectionEnd!==true)run.Reasons.push('Need a benchmark with protection verified at the end.');
    if(!int(start,1,253402300799999)||!int(interval,1,3600)||!int(meta.LogicalProcessors,1)||
        !Number.isFinite(seconds)||seconds<=0||seconds>253402300799||!Array.isArray(samples)||samples.length>100000){
      run.Reasons.push('Need the original clock, sampling interval and raw readings.');return run;
    }
    run.StartMs=start;run.DurationMs=Math.floor(seconds*1000+.5);run.IntervalMs=interval*1000;run.Readings=samples.length;
    const end=start+run.DurationMs,times=report.WorkloadMeasurement?.ElapsedMs;
    const timings=elapsedStats(times);
    if(timings){
      if(!timingMatches(report.WorkloadMeasurement,timings))run.Reasons.push('The timing summary disagrees with the original repetitions.');
      const sum=times.reduce((prev,value)=>prev+value,0);
      if(sum>run.DurationMs+2||run.DurationMs-sum>Math.max(2,Math.min(1000,.05*run.DurationMs)))run.Reasons.push('The task times do not fit the sampling window.');
    }else run.Reasons.push('No complete set of timed repetitions.');
    if(run.DurationMs<1||end>253402300799999){run.Reasons.push('Invalid recording window.');return run;}
    let previous=null,last=start,covered=0,gap=0,aggregated=false,clustered=false,badClock=false,invalid=false;
    const raw={HostCpu:[],HostRam:[]},fields=Object.fromEntries(hostCounters.map(k=>[k,[]]));
    for(const point of samples){
      const at=point?.AtMs;
      if(!int(at,start,end)||previous!==null&&at<=previous||point.Cores!==meta.LogicalProcessors){badClock=true;continue;}
      previous=at;
      if(point.Readings!=null&&point.Readings!==1||point.LastAtMs!=null&&point.LastAtMs!==at||
          point.DefenderCpuSamples!=null&&!int(point.DefenderCpuSamples,0,1)){aggregated=true;continue;}
      if(point.DefenderCpuSamples!=null&&(point.DefenderCpuSamples===1)!==(point.DefenderCpu!=null)){
        invalid=true;continue;
      }
      const values={};
      for(const key of hostCounters){
        if(key==='OtherCpu')continue;
        const v=point[key];
        if(v==null)continue;
        const limit=key==='DefenderMiB'||key==='DefenderIoMiBs'?Number.MAX_SAFE_INTEGER:100;
        if(!Number.isFinite(v)||v<0||v>limit){invalid=true;continue;}
        values[key]=v;raw[key]?.push(v);
      }
      if(values.HostCpu==null||values.HostRam==null)continue;
      if(values.DefenderCpu!=null&&values.DefenderCpu<=values.HostCpu)values.OtherCpu=values.HostCpu-values.DefenderCpu;
      const span=Math.min(run.IntervalMs,at-last);
      if(2*span<run.IntervalMs)clustered=true;
      if(span<=0)continue;
      for(const key of Object.keys(values))fields[key].push({value:values[key],span});
      covered+=span;
      gap=Math.max(gap,at-last);last=at;run.JointSamples++;
    }
    if(aggregated)run.Reasons.push('Aggregated readings cannot establish a matched window.');
    if(clustered)run.Reasons.push('A reading covers less than half the sampling period.');
    if(badClock)run.Reasons.push('Invalid sample order, time or core count.');
    if(invalid)run.Reasons.push('Invalid counter type or value.');
    run.LongestGapMs=Math.max(gap,end-last);
    run.CoveragePct=+(100*covered/run.DurationMs).toFixed(3);
    if(run.JointSamples<3||covered*10<run.DurationMs*7)run.Reasons.push('Need three paired CPU and RAM readings covering at least 70% of the run.');
    if(run.LongestGapMs>3*run.IntervalMs)run.Reasons.push('A gap exceeds three sampling periods.');
    const mean=xs=>xs.reduce((a,b)=>a+b,0)/xs.length;
    if(summary!=null){
      let consistent=summary.Count===run.Readings;
      for(const [key,values] of Object.entries(raw)){
        const avg=summary[key+'Mean'],peak=summary[key+'Peak'];
        if(summary[key+'Samples']!==values.length)consistent=false;
        if(values.length&&(!Number.isFinite(avg)||!Number.isFinite(peak)||avg<0||avg>100||peak<0||peak>100||Math.abs(avg-mean(values))>.000500001||
            Math.abs(peak-values.reduce((a,b)=>Math.max(a,b),0))>.000500001))consistent=false;
      }
      if(!consistent)run.Reasons.push('The host summary disagrees with the original readings.');
    }
    run.Metrics=hostCounters.map(key=>{
      const v=fields[key],n=v.length;
      let total=0,sum=0;
      for(const row of v){sum+=row.value*row.span;total+=row.span;}
      v.sort((a,b)=>a.value-b.value);
      let mid=null,p95=null,seen=0;
      for(let i=0;i<n;i++){
        seen+=v[i].span;
        if(mid==null&&2*seen>=total){
          mid=v[i].value;
          if(2*seen===total)mid+=(v[i+1].value-mid)/2;
        }
        if(seen*20>=19*total){p95=v[i].value;break;}
      }
      return {Metric:key,Count:n,CoveredMs:total,Mean:n?sum/total:null,Median:mid,P95:p95,Peak:v.at(-1)?.value??null};
    });
    run.Ready=!run.Reasons.length;
    return run;
  }

  const hostDefaults={MinCpuImprovementPoints:5,MinCpuImprovementPct:15,MaxRamIncreasePoints:5};
  function validHostThresholds(t){
    return !!t&&Object.keys(hostDefaults).every(k=>Number.isFinite(t[k])&&t[k]>=.1&&t[k]<=100);
  }
  function hostResult(cpu,afterCpu,ram,afterRam,limits){
    const drop=cpu-afterCpu,rise=afterRam-ram,pct=cpu>0&&Number.isFinite(100*drop/cpu)?100*drop/cpu:null,eps=1e-10;
    const absolute=drop+eps>=limits.MinCpuImprovementPoints;
    const relative=cpu>0&&drop+eps>=1&&pct+eps>=limits.MinCpuImprovementPct;
    const cpuWorse=-drop+eps>=limits.MinCpuImprovementPoints,ramWorse=rise+eps>=limits.MaxRamIncreasePoints;
    return {Outcome:cpuWorse||ramWorse?'Worse':absolute||relative?'Better':'No clear change',
      CpuDropPoints:drop,CpuDropPct:pct,RamRisePoints:rise,AbsoluteDrop:absolute,RelativeDrop:relative,CpuWorse:cpuWorse,RamWorse:ramWorse};
  }
  function assessHost(a,b,trial,limits=hostDefaults){
    const result={Outcome:'Inconclusive',Reasons:[],TailWorse:false,TradeOff:false,Metrics:[],
      CpuDropPoints:null,CpuDropPct:null,RamRisePoints:null,AbsoluteDrop:null,RelativeDrop:null,CpuWorse:null,RamWorse:null};
    if(trial.gain==null)result.Reasons.push('Workload, environment or timing checks failed.');
    if(!trial.inputMatch)result.Reasons.push('Need matching declared workload inputs.');
    for(const s of a.Reasons)result.Reasons.push('Baseline - '+s);
    for(const s of b.Reasons)result.Reasons.push('Current - '+s);
    if(a.Ready&&b.Ready){
      if(a.IntervalMs!==b.IntervalMs)result.Reasons.push('Sampling periods differ.');
      if(a.StartMs<b.StartMs+b.DurationMs&&b.StartMs<a.StartMs+a.DurationMs)result.Reasons.push('Recording windows overlap.');
    }
    if(!validHostThresholds(limits))result.Reasons.push('Invalid comparison thresholds.');
    if(!result.Reasons.length){
      Object.assign(result,hostResult(a.Metrics[0].Mean,b.Metrics[0].Mean,a.Metrics[1].Mean,b.Metrics[1].Mean,limits));
      result.TailWorse=b.Metrics[0].P95-a.Metrics[0].P95+1e-10>=limits.MinCpuImprovementPoints||
        b.Metrics[1].P95-a.Metrics[1].P95+1e-10>=limits.MaxRamIncreasePoints;
      result.TradeOff=result.Outcome==='Better'&&trial.status==='Slower'||result.Outcome==='Worse'&&trial.status==='Faster';
    }
    if(a.Metrics.length&&b.Metrics.length)result.Metrics=a.Metrics.map((v,i)=>{
      const w=b.Metrics[i],usable=(row,run)=>row.Count>=3&&row.CoveredMs*10>=run.DurationMs*7;
      const change=!result.Reasons.length&&usable(v,a)&&usable(w,b)?w.Mean-v.Mean:null;
      const pct=change!=null&&v.Mean>0?100*change/v.Mean:null;
      return {Metric:v.Metric,BeforeCount:v.Count,AfterCount:w.Count,BeforeMean:v.Mean,AfterMean:w.Mean,Delta:change,
        BeforeMs:v.CoveredMs,AfterMs:w.CoveredMs,ChangePct:Number.isFinite(pct)?pct:null,BeforeMedian:v.Median,AfterMedian:w.Median,
        BeforeP95:v.P95,AfterP95:w.P95,BeforePeak:v.Peak,AfterPeak:w.Peak};
    });
    return result;
  }

  function showHostImpact(left,right,trial){
    const a=benchmarkWindow(left),b=benchmarkWindow(right);
    const supplied=payload.Comparison?.Verification?.HostAssessment?.Criteria;
    const saved=baseline===0&&current===1&&validHostThresholds(supplied)?supplied:hostDefaults;
    const inputs=new Map(),controls=el('div','device-fields'),summary=el('div','host-outcome');
    summary.setAttribute('aria-live','polite');
    const included=el('div','device-results');
    let showing;
    function draw(){
      const settings=Object.fromEntries([...inputs].map(([key,value])=>[key,value.valueAsNumber]));
      if(!validHostThresholds(settings)){
        summary.replaceChildren(notice('Enter a number from 0.1 to 100 for each threshold.'));
        return;
      }
      const result=assessHost(a,b,trial,settings);
      const change=(x,direction)=>fmt(Math.abs(x),3)+' '+(Math.abs(x)===1?'point':'points')+' '+
        (x===0?'change':(direction==='drop'?x>0:x<0)?'lower':'higher');
      const limits='CPU drop of '+fmt(settings.MinCpuImprovementPoints,6)+' points, or '+fmt(settings.MinCpuImprovementPct,6)+
        '% with at least one point. A CPU rise of '+fmt(settings.MinCpuImprovementPoints,6)+' points or a RAM rise of '+
        fmt(settings.MaxRamIncreasePoints,6)+' points counts as worse.';
      const desc=result.Reasons.length?result.Reasons.join(' '):
        'Average CPU '+change(result.CpuDropPoints,'drop')+' · RAM '+change(result.RamRisePoints,'rise')+
        (result.CpuDropPct==null?'':' · Relative CPU change '+fmt(-result.CpuDropPct,3)+'%');
      const flags=[];
      if(result.TradeOff)flags.push(notice('The task and host moved in opposite directions. Compare both outcomes before deciding whether a change helped.'));
      if(result.TailWorse)flags.push(notice('Check the P95 increase in CPU or RAM. The average can hide short periods of higher usage.'));
      summary.replaceChildren(head('Host impact · '+result.Outcome,desc),
        body(hint(limits),...flags,hint('The comparison uses paired readings within the measured task. It cannot identify what caused a change.')));
      // Thresholds affect the verdict only. Keep the table filters intact.
      if(showing||!result.Metrics.length)return;
      showing=true;
      const labels=new Map(metrics.map(([key,label,unit])=>[key,[label,unit]]));
      labels.set('OtherCpu',['Remaining CPU','%']);
      included.append(grid('Matched benchmark counters',result.Metrics,[
        col('Metric',x=>labels.get(x.Metric)[0]),col('Unit',x=>labels.get(x.Metric)[1]),
        numCol('Baseline mean','BeforeMean'),numCol('Current mean','AfterMean'),numCol('Mean change','Delta'),
        numCol('Change (%)','ChangePct'),numCol('Baseline median','BeforeMedian'),numCol('Current median','AfterMedian'),
        numCol('Baseline P95','BeforeP95'),numCol('Current P95','AfterP95'),numCol('Baseline peak','BeforePeak'),
        numCol('Current peak','AfterPeak'),numCol('Baseline readings','BeforeCount'),numCol('Current readings','AfterCount'),
        timeCol('Baseline covered','BeforeMs'),timeCol('Current covered','AfterMs')
      ],{sub:'Means and percentiles are weighted by covered time. Changes use current minus baseline, in points for percentages. Each counter needs three readings and 70% coverage in both runs. Remaining CPU subtracts Defender CPU when available and no greater than host CPU.'}));
    }
    for(const [key,label] of [['MinCpuImprovementPoints','Minimum CPU drop in points'],
      ['MinCpuImprovementPct','Minimum relative CPU drop (%)'],['MaxRamIncreasePoints','RAM increase limit in points']]){
      const input=el('input');input.type='number';input.min='0.1';input.max='100';input.step='any';
      input.value=String(saved[key]);input.setAttribute('aria-label',label);input.oninput=draw;
      inputs.set(key,input);controls.append(el('label','picker',label,input));
    }
    const restore=button('Restore saved thresholds',()=>{for(const [k,input] of inputs)input.value=String(saved[k]);draw();});
    main.append(panel(summary,body(el('details','device-conditions',el('summary','','Change comparison thresholds'),controls,restore,
      hint('These values apply to this view only. They do not change Defender or the saved reports.')))));
    main.append(grid('Benchmark counter windows',[{label:'Baseline',...a},{label:'Current',...b}],[
      col('Run','label'),numCol('Readings','Readings'),numCol('Paired','JointSamples'),pctCol('Time covered','CoveragePct'),
      timeCol('Largest gap','LongestGapMs'),timeCol('Sample period','IntervalMs'),timeCol('Window','DurationMs')
    ],{compact:true,sub:'Each CPU and RAM reading covers up to one preceding sample period. Runs require three pairs, at least 70% coverage and no pair closer than half a period.'}),included);
    draw();
  }
