  // Rebuild every interval, sequence and comparison from literal source
  // columns. Absolute nanoseconds are outside the safe Number range.
  function validBuildTimings(report) {
    try {
      const t=report.BuildTimings,m=report.ReportMetadata;
      const check=ok=>{if(!ok)throw Error('Timing input');};
      const schema=(row,names)=>{
        const fields=names.split(' ');
        check(row&&typeof row==='object'&&!Array.isArray(row)&&Object.keys(row).length===fields.length&&fields.every(k=>Object.hasOwn(row,k)));
      };
      const same=(saved,derived)=>{
        schema(saved,Object.keys(derived).join(' '));
        for(const [k,v] of Object.entries(derived))check(saved[k]===v);
      };
      const good=text=>typeof text==='string'&&text.length<=512&&text.trim()&&
        !/[\p{Cc}\p{Cf}\p{Cs}\u2028\u2029\ufffe\uffff]/u.test(text);
      const maximum=9223372036854775807n,unit=1000000000n;
      const sec=s=>{
        check(typeof s==='string'&&s.length<=20&&/^(?:(?:0|[1-9][0-9]{0,9})(?:\.[0-9]{1,9})?|\.[0-9]{1,9})$/.test(s));
        const [a,b='']=s.split('.');
        const v=BigInt(a||0)*unit+BigInt(b.padEnd(9,'0'));
        check(v<=maximum);
        return v;
      };
      const time=(s,iso)=>{
        check(typeof s==='string'&&s.length<=40);
        if(!iso){check(!s.startsWith('.'));return sec(s);}
        const parts=/^(\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d)\.(\d{7})(Z|([-+])(\d\d):(\d\d))$/.exec(s);
        check(parts&&parts[3]!=='-00:00'&&!s.startsWith('0000'));
        const when=new Date(parts[1]+'Z');
        check(when.toISOString()===parts[1]+'.000Z');
        const minutes=parts[3]==='Z'?0:Number(parts[5])*60+Number(parts[6]);
        check(minutes<=840&&Number(parts[6]||0)<60);
        const epoch=BigInt(when.getTime())*1000000n+BigInt(parts[2])*100n-
          BigInt((parts[4]==='-'?-1:1)*minutes)*60n*unit;
        check(epoch>=0n&&epoch<=maximum);
        return epoch;
      };
      const factor=(a,b)=>{
        const scaled=(BigInt(b)*unit+BigInt(a)/2n)/BigInt(a);
        return String(scaled/unit)+'.'+String(scaled%unit).padStart(9,'0');
      };
      check(m.Kind==='BuildTimings'&&m.SchemaVersion===3&&m.ComputerName==='Saved build timings'&&!m.Redacted);
      schema(t,'Sources Runs Steps Pairs');
      for(const [k,limit] of Object.entries({Sources:32,Runs:64,Steps:4096,Pairs:32768}))
        check(Array.isArray(t[k])&&t[k].length<=limit&&(k==='Pairs'||t[k].length>0));
      let total=0,pos=0,run=0,pairs=0,reference=null;
      const hashes=new Set(),encoder=new TextEncoder();
      for(const [idx,src] of t.Sources.entries()) {
        schema(src,'Id FileName Bytes Sha256');
        check(src.Id===idx+1&&good(src.FileName)&&src.FileName.length<=255&&/\.csv$/i.test(src.FileName)&&!/[\\/:]/.test(src.FileName)&&
          Number.isInteger(src.Bytes)&&src.Bytes>0&&src.Bytes<=4194304&&(total+=src.Bytes)<=8388608&&
          typeof src.Sha256==='string'&&/^[A-F0-9]{64}$/.test(src.Sha256)&&!hashes.has(src.Sha256));
        hashes.add(src.Sha256);
        check(t.Steps[pos].SourceId===src.Id);
        const iso=t.Steps[pos].Start.includes('T');
        let previous=0n,pass=0,line=0,minBytes=0,maxBytes=3;
        while(t.Steps[pos]?.SourceId===src.Id) {
          const info={Id:++run,SourceId:src.Id,Pass:++pass,Clock:iso?'ISO offset':'Unix seconds',
            Steps:0,StartUnixNs:null,EndUnixNs:null,SpanNs:0,WorkNs:0,GapNs:0,LongestStep:0,LongestNs:0,
            Matched:0,Changed:0,Added:0,Missing:0,MatchedReferenceNs:null,MatchedCurrentNs:null};
          const steps=[];
          do {
            const row=t.Steps[pos++];
            schema(row,'RunId SourceId Line Step Command Start End Seconds StartUnixNs EndUnixNs DurationNs GapNs');
            check(row.RunId===run&&row.Step===++info.Steps&&row.Step<=512&&row.Line===++line&&good(row.Command));
            const a=time(row.Start,iso),b=time(row.End,iso),n=sec(row.Seconds);
            check(a>=previous&&b>a&&b-a===n);
            const escaped=row.Command.replaceAll("'","''"),octets=encoder.encode(escaped).length;
            minBytes+=6+String(row.Step).length+octets+row.Start.length+row.End.length+row.Seconds.length+(line===1?0:1);
            maxBytes+=4096+2+octets-escaped.length;
            if(!steps.length)info.StartUnixNs=String(a);
            check(b-BigInt(info.StartUnixNs)<=604800n*unit);
            check(row.StartUnixNs===String(a)&&row.EndUnixNs===String(b)&&row.DurationNs===Number(n)&&
              row.GapNs===(steps.length?Number(a-previous):0));
            info.WorkNs+=row.DurationNs;
            info.GapNs+=row.GapNs;
            if(row.DurationNs>info.LongestNs){info.LongestStep=row.Step;info.LongestNs=row.DurationNs;}
            steps.push(row);
            previous=b;
          }while(t.Steps[pos]?.SourceId===src.Id&&t.Steps[pos].Step!==1);
          info.EndUnixNs=String(previous);
          info.SpanNs=Number(previous-BigInt(info.StartUnixNs));
          if(!reference)reference=steps;
          else for(let j=0;j<Math.max(reference.length,steps.length);j++) {
            const a=reference[j],b=steps[j];
            const state=!a?'Added':!b?'Missing':a.Command!==b.Command?'Changed':'Matched';
            const pair={RunId:run,Step:j+1,State:state,ReferenceNs:a?.DurationNs??null,CurrentNs:b?.DurationNs??null,DeltaNs:null,Ratio:null};
            info[state]++;
            if(state==='Matched') {
              pair.DeltaNs=String(b.DurationNs-a.DurationNs);
              pair.Ratio=factor(a.DurationNs,b.DurationNs);
              info.MatchedReferenceNs=(info.MatchedReferenceNs??0)+a.DurationNs;
              info.MatchedCurrentNs=(info.MatchedCurrentNs??0)+b.DurationNs;
            }
            same(t.Pairs[pairs++],pair);
          }
          same(t.Runs[run-1],info);
        }
        check(src.Bytes>=minBytes&&src.Bytes<=maxBytes);
      }
      check(pos===t.Steps.length&&run===t.Runs.length&&pairs===t.Pairs.length);
      return true;
    } catch {return false;}
  }

  function showBuildTimings(report) {
    if(!validBuildTimings(report)){main.append(notice('Invalid build timings. Check the sequence and clocks.','bad'));return;}
    const t=report.BuildTimings,first=t.Steps.filter(x=>x.RunId===1),multiple=t.Runs.length>1;
    const time=n=>n==null?'—':Math.abs(n)<1000?fmt(n)+' ns':Math.abs(n)<1000000?fmt(n/1e3,3)+' µs':
      Math.abs(n)<1e9?fmt(n/1e6,4)+' ms':fmt(n/1e9,4)+' s';
    const nano=(title,key)=>col(title,key,time,true,'',title+' (ns)');
    const label=row=>'Run '+row.Id+' · '+t.Sources[row.SourceId-1].FileName+' · pass '+row.Pass+' · '+row.Clock;
    const views=multiple?['Steps','Compare steps','Runs','Sources']:['Steps','Runs','Sources'];
    const holder=el('div','review-target batch-panels'),cards=el('div','metrics breakdown-metrics');
    const chart=el('div','step-chart'),nav=el('div','review-nav'),target=el('div','review-target');
    let index=multiple?2:1,view='Steps',table;
    const picker=select('Build run',t.Runs.map(x=>[x.Id,label(x)]),index,v=>{index=Number(v);render();});
    picker.classList.add('step-picker');
    main.append(cards,holder);
    holder.append(panel(head('Recorded sequence','Elapsed time by position in this run. Select a step to inspect its clocks.',picker),body(chart)),
      hint('These files do not establish protection state, cache state or command success. Matching requires the same position and exact command text.'),
      nav,target);
    const inspect=(step,other)=>{
      const fields=(row,title)=>row?group(title,descriptions([['Command',row.Command],['Input',label(t.Runs[row.RunId-1])],
        ['Source line',row.Line],['Start',row.Start],['Finish',row.End],['Submitted seconds',row.Seconds],
        ['Elapsed ns',String(row.DurationNs)],['Preceding gap ns',String(row.GapNs)],['Start Unix ns',row.StartUnixNs],['End Unix ns',row.EndUnixNs]])):null;
      detail('Build step '+(step||other).Step,fields(step,'Selected run'),fields(other,'Reference run'),
        hint('The command is saved text. This report never runs it.'));
    };
    function track(row,largest) {
      const strip=svg('svg',{viewBox:'0 0 1000 10',preserveAspectRatio:'none','aria-hidden':'true'});
      strip.append(svg('rect',{x:0,y:0,width:1000,height:10,rx:4,fill:'var(--line)'}),
        svg('rect',{x:0,y:0,width:Math.max(1,1000*row.DurationNs/largest),height:10,rx:4,fill:row.DurationNs===largest?'var(--c3)':'var(--c1)'}));
      const b=button('',()=>inspect(row,index===1?null:first[row.Step-1]),'build-bar');
      b.append(el('span','step-number',String(row.Step)),el('span','step-title',row.Command),strip,el('strong','',time(row.DurationNs)));
      b.title=row.Command+' · '+row.DurationNs+' ns';
      return b;
    }
    function render() {
      table?.dispose?.();
      const run=t.Runs[index-1],items=t.Steps.filter(s=>s.RunId===index),pairs=t.Pairs.filter(p=>p.RunId===index);
      const ref=index===1;
      const scope=ref?'Reference run':fmt(run.Changed)+' changed · '+fmt(run.Added)+' added · '+fmt(run.Missing)+' missing';
      cards.replaceChildren(
        kpi('Command time',time(run.WorkNs),fmt(run.Steps)+' consecutive steps','clock'),
        kpi('Between steps',time(run.GapNs),'Time outside commands','activity'),
        kpi('Recorded span',time(run.SpanNs),'First start to last finish','timing'),
        kpi('Matched steps',ref?'—':fmt(run.Matched)+' / '+fmt(pairs.length),scope,'compare','purple'));
      chart.replaceChildren(...items.slice(0,12).map(row=>track(row,run.LongestNs)));
      if(items.length>12)chart.append(hint('First 12 of '+fmt(items.length)+' steps. The scale uses the longest step in the entire run.'));
      if(!ref&&run.Matched)chart.append(hint('Time in matching steps · reference '+time(run.MatchedReferenceNs)+' · selected '+time(run.MatchedCurrentNs)+'.'));
      nav.replaceChildren(segments('Build views',views,view,v=>{view=v;render();}));
      if(view==='Steps'){
        table=grid('Recorded steps',items,[
          numCol('Step','Step'),openCol('Command','Command',row=>inspect(row,ref?null:first[row.Step-1])),
          nano('Elapsed','DurationNs'),nano('Gap','GapNs'),col('Reported seconds','Seconds'),
          numCol('Source','SourceId'),numCol('Line','Line'),numCol('Run','RunId'),
          col('Start','Start'),col('End','End'),col('Start Unix ns','StartUnixNs'),col('End Unix ns','EndUnixNs')
        ],{sub:'The gap runs from the preceding finish to this start. CSV preserves all clock fields.',
          columnsLabel:'Step columns',columnSets:{Overview:['Step','Command','Elapsed','Gap','Reported seconds'],
            Clock:['Step','Line','Start','End','Start Unix ns','End Unix ns'],'All columns':null}});
      }else if(view==='Compare steps'){
        if(ref){
          target.replaceChildren(notice('Choose another build run to compare its steps with run 1.','info'));
          return;
        }
        const change=v=>v.DeltaNs==null?null:Number(v.DeltaNs);
        table=grid('Step comparison',pairs,[
          openCol('Step','Step',p=>inspect(items[p.Step-1],first[p.Step-1])),
          col('Match','State',v=>tag(v,v==='Matched'?'info':'warn')),nano('Reference','ReferenceNs'),
          nano('Selected','CurrentNs'),nano('Difference',change),
          col('Ratio','Ratio',v=>v==null?'—':v==='0.000000000'?'<0.000000001×':v.replace(/\.?0+$/,'')+'×',true),
          col('Reference command',p=>first[p.Step-1]?.Command),col('Selected command',p=>items[p.Step-1]?.Command),
          numCol('Run','RunId')
        ],{sub:'Selected minus reference. The ratio divides selected time by reference time. Changed, missing and extra commands have no difference or ratio.',
          filters:[['Step match',p=>p.State]],columnsLabel:'Comparison columns',columnSets:{
            Time:['Step','Match','Reference','Selected','Difference','Ratio'],
            Commands:['Step','Match','Reference command','Selected command'],'All columns':null}});
      }else if(view==='Runs'){
        table=grid('Build runs',t.Runs,[
          openCol('Run','Id',row=>{index=row.Id;picker.value=String(index);view='Steps';render();}),
          numCol('Source','SourceId'),numCol('Pass','Pass'),col('Clock','Clock'),numCol('Steps','Steps'),
          nano('Work','WorkNs'),nano('Gaps','GapNs'),nano('Span','SpanNs'),numCol('Longest step','LongestStep'),nano('Longest time','LongestNs'),
          numCol('Matched','Matched'),numCol('Changed','Changed'),numCol('Added','Added'),numCol('Missing','Missing'),
          nano('Matched reference','MatchedReferenceNs'),nano('Matched selected','MatchedCurrentNs'),
          col('Start Unix ns','StartUnixNs'),col('End Unix ns','EndUnixNs')
        ],{sub:'A sequence restarting at step 1 opens another run. Select a run number to inspect its steps.',
          columnsLabel:'Run columns',columnSets:{Overview:['Run','Source','Pass','Clock','Steps','Work','Gaps','Span'],
            Coverage:['Run','Matched','Changed','Added','Missing','Matched reference','Matched selected'],'All columns':null}});
      }else{
        table=grid('Timing sources',t.Sources,[numCol('Source','Id'),col('File','FileName'),numCol('Bytes','Bytes'),col('SHA-256','Sha256')],
          {sub:'File identities refer to the original bytes. File names and clock formats cannot identify the host operating system.'});
      }
      target.replaceChildren(table);
    }
    render();
  }
