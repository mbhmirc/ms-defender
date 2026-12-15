  // Relative cost compares a row with the most expensive row of the same
  // category. Absolute thresholds are preserved in a separate column.
  function relativeCost(ticks,peak) {
    return peak>0?(ticks*2>peak?'HIGH':ticks*5>peak?'MEDIUM':'LOW'):null;
  }
  function validScanRow(x) {
    if(!x||!['Measured','Skipped','Unknown'].includes(x.State)) return false;
    if((x.Skip!=null&&typeof x.Skip!=='string'&&x.Skip!==0)||(x.Type!=null&&typeof x.Type!=='string')) return false;
    if(/^(Skipped|SkippedScan|ScanSkipped)$/i.test(x.Type)||/^(Optimization|Excluded|Exclusion|Skipped)$/i.test(x.Skip)) return x.State==='Skipped';
    const measured=number(x.DurationMs)!=null&&x.DurationMs>=0&&Number.isSafeInteger(scanTicks(x.DurationMs));
    if(x.Skip==null) return x.State!=='Measured'||measured;
    return x.State===(measured&&/^(0|None|Not skipped|NotSkipped)$/i.test(x.Skip)?'Measured':'Unknown');
  }
  function measuredScan(x) { return x?.State==='Measured'&&validScanRow(x); }
  function validRankings(input,profile) {
    if(Array.isArray(profile?.Rows)) {
      const counts={Measured:0,Skipped:0,Unknown:0,SourceRows:profile.Rows.length};
      for(const row of profile.Rows) {
        if(!validScanRow(row)) return false;
        counts[row.State]++;
      }
      if(Object.keys(counts).some(k=>profile[k]!=null&&profile[k]!==counts[k])) return false;
    }
    const rankFields=['Rank','RelativeBand','PeakPercent','ListedPercent','CumulativePercent','MinMs','ReportedMeanMs','MedianMs','MaxMs'];
    if(!input?.some(x=>rankFields.some(k=>Object.prototype.hasOwnProperty.call(x,k)))) return true;
    const groups=new Map(),ordinals=new Set();
    for(const x of input) {
      if(!['File','Extension','Process','Path','Scan'].includes(x.Category)||number(x.DurationMs)==null||x.DurationMs<0) return false;
      const t=scanTicks(x.DurationMs);
      if(!Number.isSafeInteger(t)) return false;
      if(x.Category==='Scan'&&x.ScanState!=='Measured') {
        if(!['Unknown','Skipped'].includes(x.ScanState)||rankFields.some(k=>x[k]!=null)||x.Impact!=null) return false;
        continue;
      }
      if(x.Category==='Extension'&&x.SourceOrdinal!=null) {
        if(!Number.isSafeInteger(x.SourceOrdinal)||x.SourceOrdinal<1||ordinals.has(x.SourceOrdinal)) return false;
        ordinals.add(x.SourceOrdinal);
      }
      if(!Number.isInteger(x.Rank)||x.Rank<1) return false;
      if(!groups.has(x.Category)) groups.set(x.Category,[]);
      groups.get(x.Category).push({x,t});
      for(const field of ['MinMs','ReportedMeanMs','MedianMs','MaxMs']) {
        const v=x[field];
        if(v!=null&&(number(v)==null||v<0||v<(x.MinMs??0)||v>(x.MaxMs??x.DurationMs)||v>x.DurationMs)) return false;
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
  // A repeated normalized suffix is not an identity. Use the source entry
  // number when available and never merge contradictory or ambiguous rows.
  function sameExtension(r,h) {
    return r.Category==='Extension'&&lower(r.Item)===lower(h.Extension)&&
      (r.SourceOrdinal==null&&h.SourceOrdinal==null||r.SourceOrdinal!=null&&r.SourceOrdinal===h.SourceOrdinal)&&
      number(r.DurationMs)!=null&&number(h.TotalDurationMs)!=null&&Math.abs(r.DurationMs-h.TotalDurationMs)<=.00501&&
      (r.Count==null||h.Count==null||r.Count===h.Count);
  }
  function relatedExtension(r,report) {
    const matches=hotspots(report).filter(h=>sameExtension(r,h));
    if(matches.length!==1) return null;
    return arr(report.PerformanceImpactTable).filter(q=>sameExtension(q,matches[0])).length===1?matches[0]:null;
  }
  const rankTime=(title,key)=>col(title,key,scanLabel,true,'',title+' (ms)');
  function rankDetails(r) {
    const status=r.ScanState?[['Measurement',r.ScanState]]:[];
    if(!r.Rank) return status;
    return [...status,
      ['Category rank',fmt(r.Rank)],['Relative band',r.RelativeBand],['Of category peak',percent(r.PeakPercent)],
      ['Listed share',percent(r.ListedPercent)],['Cumulative share',percent(r.CumulativePercent)],
      ['Reported minimum',scanLabel(r.MinMs)],['Reported mean',scanLabel(r.ReportedMeanMs)],
      ['Reported median',scanLabel(r.MedianMs)],['Reported maximum',scanLabel(r.MaxMs)]
    ];
  }
  function impactTable(rows,opts={}) {
    const ranks=!opts.compact&&rows.some(r=>r.Rank||r.ScanState);
    return grid('Performance impact',rows,[
      openCol('Item','Item',showImpact,'path'),col('Category','Category'),rankTime('Duration','DurationMs'),numCol('Scans','Count'),
      rankTime('Mean',r=>number(r.Count)>0&&number(r.DurationMs)!=null?r.DurationMs/r.Count:null),impactCol(),
      ...(ranks?[col('Status','ScanState'),numCol('Category rank','Rank'),col('Relative cost','RelativeBand',impact),
        col('Of peak','PeakPercent',relativeCell,true,'','Of peak (%)'),
        col('Listed share','ListedPercent',percent,true,'','Listed share (%)'),
        col('Cumulative','CumulativePercent',percent,true,'','Cumulative (%)'),
        rankTime('Minimum','MinMs'),rankTime('Reported mean','ReportedMeanMs'),rankTime('Median','MedianMs'),rankTime('Maximum','MaxMs')]:[])
    ],{...opts,sort:2,filters:[['Categories',r=>r.Category,opts.category],['Impact levels',r=>r.Impact],
      ...(ranks?[['Relative band',r=>r.RelativeBand]]:[])],
      sub:ranks?'Rank and share include ties in each listed category. Skipped and unknown scans have no rank. High relative cost exceeds 50% of the peak, medium exceeds 20%. Impact uses absolute thresholds.':opts.sub});
  }

  function scanRecordGrid(rows,platform) {
    const labelled=rows.some(x=>x.ReportedStart||x.ReportedEnd);
    const ticks=x=>measuredScan(x)?scanTicks(x.DurationMs):null;
    const peak=rows.reduce((max,x)=>Math.max(max,ticks(x)||0),0);
    const share=x=>peak>0&&ticks(x)!=null?100*ticks(x)/peak:null;
    const band=x=>ticks(x)!=null?relativeCost(ticks(x),peak):null;
    function inspect(x) {
      detail(text(x.Target),group('Recorded scan',descriptions([
        ['Process',x.Process],['Process ID',x.Pid],
        ...(platform?[['PID source',x.PidSource],['Reported caller',x.CallerIdToken],
          ['Target PID',x.ScannedProcessId],['Thread ID',x.ThreadId]]:[]),
        ['Measurement',x.State],['Duration',scanLabel(x.DurationMs)],
        ['Type',x.Type],['Reason',x.Reason],['Skip reason',x.Skip],['Of scan peak',percent(share(x))],
        ['Start offset',scanLabel(x.OffsetMs)],
        ...(labelled?[['Source start',x.ReportedStart],['Source end',x.ReportedEnd]]:[])
      ])));
    }
    return grid('Recorded scans',rows,[
      openCol('File','Target',inspect,'path'),col('Process','Process'),rankTime('Duration','DurationMs'),
      col('Relative cost',band,impact),col('Of peak',share,relativeCell,true,'','Of peak (%)'),
      col('Status','State'),col('Reason','Reason'),col('Type','Type'),col('Skip reason','Skip'),
      col('PID','Pid'),...(platform?replayIdentityColumns():[]),rankTime('Start offset','OffsetMs'),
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
    if(rows.length) tables.push(scanRecordGrid(rows,!!platformReplay(report)));
    if(hotspots(report).length) tables.push(hotspotTable(hotspots(report)));
    if(tables.length>1&&rows.length) main.append(rankSearch(tables));
    main.append(...tables);
    main.append(hint('Select any item to inspect its evidence. Similar scan work appears in multiple categories. Compare like categories only.'));
  }
