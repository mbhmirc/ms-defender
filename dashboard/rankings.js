  // Relative cost compares a row with the most expensive row of the same
  // category. Absolute thresholds are preserved in a separate column.
  function relativeCost(ticks,peak) {
    return peak>0?(ticks*2>peak?'HIGH':ticks*5>peak?'MEDIUM':'LOW'):null;
  }
  function validRankings(input) {
    if(!input?.some(x=>x.PeakPercent!==undefined||x.RelativeBand!==undefined)) return true;
    const groups=new Map();
    for(const x of input) {
      if(!['File','Extension','Process','Path','Scan'].includes(x.Category)||
        !(Number.isInteger(x.Rank)&&x.Rank>0)||number(x.DurationMs)==null||x.DurationMs<0) return false;
      const t=Math.round(x.DurationMs*10000);
      if(!Number.isSafeInteger(t)) return false;
      if(!groups.has(x.Category)) groups.set(x.Category,[]);
      groups.get(x.Category).push({x,t});
      for(const field of ['MinMs','ReportedMeanMs','MedianMs','MaxMs']) {
        const v=x[field];
        if(v!=null&&(number(v)==null||v<(x.MinMs??0)||v>(x.MaxMs??x.DurationMs)||v>x.DurationMs)) return false;
      }
    }
    const approx=(v,expected)=>expected==null?v==null:number(v)!=null&&Math.abs(v-expected)<0.000001;
    for(const rows of groups.values()) {
      rows.sort((a,b)=>b.t-a.t);
      const maximum=rows[0].t,total=rows.reduce((n,r)=>n+r.t,0);
      if(!Number.isSafeInteger(total)) return false;
      let first=0,cumulative=0;
      while(first<rows.length) {
        const t=rows[first].t;
        let end=first+1;
        while(end<rows.length&&rows[end].t===t) end++;
        cumulative+=(end-first)*t;
        for(let i=first;i<end;i++) {
          const x=rows[i].x;
          if(x.Rank!==first+1||x.RelativeBand!==relativeCost(t,maximum)||
            !approx(x.PeakPercent,maximum?100*t/maximum:null)||
            !approx(x.ListedPercent,total?100*t/total:null)||
            !approx(x.CumulativePercent,total?100*cumulative/total:null)) return false;
        }
        first=end;
      }
    }
    return true;
  }
  function relativeCell(pct) {
    if(number(pct)==null) return '—';
    return el('span','rank-percent',track(pct/100),percent(pct));
  }
  function rankDetails(r) {
    if(!r.Rank) return [];
    return [
      ['Category rank',fmt(r.Rank)],['Relative band',r.RelativeBand],['Of category peak',percent(r.PeakPercent)],
      ['Listed share',percent(r.ListedPercent)],['Cumulative share',percent(r.CumulativePercent)],
      ['Reported minimum',duration(r.MinMs)],['Reported mean',duration(r.ReportedMeanMs)],
      ['Reported median',duration(r.MedianMs)],['Reported maximum',duration(r.MaxMs)]
    ];
  }
  function impactTable(rows,opts={}) {
    const ranks=!opts.compact&&rows.some(r=>r.Rank);
    return grid('Performance impact',rows,[
      openCol('Item','Item',showImpact,'path'),col('Category','Category'),timeCol('Duration','DurationMs'),numCol('Scans','Count'),
      timeCol('Mean',r=>number(r.Count)>0&&number(r.DurationMs)!=null?r.DurationMs/r.Count:null),impactCol(),
      ...(ranks?[numCol('Category rank','Rank'),col('Relative cost','RelativeBand',impact),
        col('Of peak','PeakPercent',relativeCell,true,'','Of peak (%)'),
        col('Listed share','ListedPercent',percent,true,'','Listed share (%)'),
        col('Cumulative','CumulativePercent',percent,true,'','Cumulative (%)'),
        timeCol('Minimum','MinMs'),timeCol('Reported mean','ReportedMeanMs'),timeCol('Median','MedianMs'),timeCol('Maximum','MaxMs')]:[])
    ],{...opts,sort:2,filters:[['Categories',r=>r.Category,opts.category],['Impact levels',r=>r.Impact],
      ...(ranks?[['Relative band',r=>r.RelativeBand]]:[])],
      sub:ranks?'Rank and share use all listed items in each category, including ties. High relative cost exceeds 50% of the peak, medium exceeds 20%. Impact uses absolute thresholds.':opts.sub});
  }

  function scanRecordGrid(rows) {
    const labelled=rows.some(x=>x.ReportedStart||x.ReportedEnd);
    const ticks=x=>x.State==='Measured'&&number(x.DurationMs)!=null?Math.round(x.DurationMs*10000):null;
    const peak=rows.reduce((max,x)=>Math.max(max,ticks(x)||0),0);
    const share=x=>peak>0&&ticks(x)!=null?100*ticks(x)/peak:null;
    const band=x=>ticks(x)!=null?relativeCost(ticks(x),peak):null;
    function inspect(x) {
      detail(text(x.Target),group('Recorded scan',descriptions([
        ['Process',x.Process],['Process ID',x.Pid],['Measurement',x.State],['Duration',duration(x.DurationMs)],
        ['Type',x.Type],['Reason',x.Reason],['Skip reason',x.Skip],['Of scan peak',percent(share(x))],
        ['Start offset',duration(x.OffsetMs)],
        ...(labelled?[['Source start',x.ReportedStart],['Source end',x.ReportedEnd]]:[])
      ])));
    }
    return grid('Recorded scans',rows,[
      openCol('File','Target',inspect,'path'),col('Process','Process'),timeCol('Duration','DurationMs'),
      col('Relative cost',band,impact),col('Of peak',share,relativeCell,true,'','Of peak (%)'),
      col('Status','State'),col('Reason','Reason'),col('Type','Type'),col('Skip reason','Skip'),
      col('PID','Pid'),timeCol('Start offset','OffsetMs'),
      ...(labelled?[col('Source start','ReportedStart'),col('Source end','ReportedEnd')]:[])
    ],{sort:2,filters:[['Measurement',x=>x.State],['Scan type',x=>x.Type],['Scan cost',band]],
      sub:'All supplied scan rows. The peak uses measured scans only.'+(labelled?' Source times are display labels without a verified clock.':'')});
  }
  function rankSearch(tables) {
    const needle=el('input');
    needle.type='search';
    needle.setAttribute('aria-label','Search across tables');
    needle.placeholder='Search rankings, scans and extensions…';
    function apply(clear) {
      if(clear) needle.value='';
      tables.forEach(table=>table.setQuery?.(needle.value,clear));
    }
    const form=el('form','filters rank-filter',needle,button('Search all',()=>apply(false),'primary'),
      button('Reset tables',()=>apply(true)));
    form.onsubmit=e=>{e.preventDefault();apply(false);};
    return form;
  }
  function explorer(report,opts) {
    const context=report.SourceInfo?.Context;
    if(context) main.append(panel(head(context.Application||'Collector labels',context.Description),
      body(descriptions([['Source',report.SourceInfo.Format],['OS',context.OS],['Defender version',context.Version],
        ['Reported time',context.ReportedAt]]),hint('Labels come from the supplied file. The application name does not limit the recording to that application.'))));
    const tables=[impactTable(impacts(report),opts)];
    const rows=arr(report.ScanProfile?.Rows);
    if(rows.length) tables.push(scanRecordGrid(rows));
    if(hotspots(report).length) tables.push(hotspotTable(hotspots(report)));
    if(tables.length>1&&rows.length) main.append(rankSearch(tables));
    main.append(...tables);
    main.append(hint('Select any item to inspect its evidence. Similar scan work appears in multiple categories. Compare like categories only.'));
  }
