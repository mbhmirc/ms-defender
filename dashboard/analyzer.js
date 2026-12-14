  // Saved observations only. Target aliases are local to the selected report.
  function showAnalyzerConnectivity(data) {
    if(!data) return;
    const tests=arr(data.Tests),methods=arr(data.Attempts),certs=arr(data.Certificates),health=arr(data.SecurityCenter);
    const origin=row=>group('Source',descriptions([['Member',row.SourceFile],['Line',row.Line],['SHA-256',row.SourceHash]]));
    const showTest=row=>{
      const attempts=methods.filter(m=>m.Test===row.Test&&m.Target===row.Target&&m.Context===row.Context);
      const related=certs.filter(c=>c.Target===row.Target);
      detail(text(row.Target)+' · '+text(row.Context),descriptions([
        ['Test',row.Test],['Recorded result',row.Status],['HTTP 200',row.Succeeded200],['Failed',row.Failed],
        ['Absent',row.Absent],['Other',row.Other]]),
        attempts.length&&group('Methods',descriptions(attempts.map(m=>[text(m.Method),
          text(m.Outcome)+(m.Code!=null&&m.Outcome!=='Succeeded (200)'?' · '+text(m.Code):'')+' · line '+text(m.Line)]))),
        related.length&&group('Certificate observations for this target',
          descriptions(related.slice(0,30).map(c=>[c.Observation,text(c.SourceFile)+' · '+text(c.Line)])),
          hint('Only the target is shared. These observations may come from another check or context.')),
        origin(row));
    };
    if(data.Limited||number(data.Rejected)>0) main.append(notice(
      (data.Limited?'Connectivity input reached a reading limit. ':'')+
      (number(data.Rejected)>0?fmt(data.Rejected)+' unsupported or malformed observations were ignored.':'')+
      ' Some results may be missing.','warn'));
    if(tests.length) main.append(grid('Recorded connectivity tests',tests,[
      openCol('Target','Target',showTest),col('Context','Context'),numCol('Test','Test'),
      col('Result','Status',v=>tag(text(v),v==='200 recorded'?'info':'warn')),numCol('Methods','Methods'),
      numCol('HTTP 200','Succeeded200'),numCol('Failed','Failed'),numCol('Absent','Absent'),numCol('Other','Other'),
      col('Member','SourceFile'),numCol('Line','Line')
    ],{filters:[['Test contexts',r=>r.Context],['Test results',r=>r.Status]],
      sub:fmt(data.With200)+' of '+fmt(tests.length)+' tests recorded HTTP 200 on at least one method. Each target represents an exact address within this import. Select it to review the saved responses.'}));
    if(methods.length) main.append(grid('Proxy method results',methods,[
      numCol('Test','Test'),col('Target','Target'),col('Context','Context'),numCol('Step','Number'),
      col('Method','Method'),col('Response','Outcome'),col('Code','Code'),col('Member','SourceFile'),numCol('Line','Line')
    ],{filters:[['Proxy methods',r=>r.Method],['Method outcomes',r=>r.Outcome],['Method contexts',r=>r.Context]],
      sub:'These responses were recorded by Client Analyzer. An absent method was unavailable. Other includes responses that cannot be classified here.'}));
    if(certs.length) main.append(grid('Certificate observations',certs,[
      openCol('Target','Target',r=>detail(text(r.Target),descriptions([['Observation',r.Observation]]),origin(r))),
      col('Observation','Observation'),col('Member','SourceFile'),numCol('Line','Line')
    ],{filters:[['Certificate results',r=>r.Observation]],
      sub:'Issuer names are omitted. An issuer or root observation alone cannot establish certificate trust.'}));
    if(health.length) main.append(grid('Windows Security Center',health,[
      openCol('Area','Area',r=>detail(text(r.Area),descriptions([['Reported health',r.Health]]),origin(r))),
      col('Reported health','Health',v=>tag(text(v),v==='Good'?'ok':v==='Poor'?'bad':'warn')),col('Member','SourceFile'),numCol('Line','Line')
    ],{filters:[['Reported health states',r=>r.Health]],sub:'Provider health at collection time. These values may differ from the current device state.'}));
  }
