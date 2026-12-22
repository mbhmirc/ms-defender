  function operationalClock(v){
    if(!registryAscii(v)||v.toUpperCase()!==v)return null;
    const m=/^([0-9]{1,4})([-/.])([0-9]{1,2})\2([0-9]{1,4}) ([0-9]{1,2})([:.])([0-9]{2})\6([0-9]{2})(?:\.[0-9]{1,7})?( AM| PM|Z|[+-][0-9]{2}:[0-9]{2})?$/.exec(v);
    if(!m)return null;
    const a=+m[1],b=+m[3],c=+m[4],h=+m[5],z=m[9]||'';
    const date=(y,mo,d)=>y>0&&mo>0&&mo<=12&&d>0&&d<=[31,y%4===0&&(y%100!==0||y%400===0)?29:28,31,30,31,30,31,31,30,31,30,31][mo-1];
    if((z.startsWith(' ')?h<1||h>12:h>23)||+m[7]>59||+m[8]>59)return 'Invalid';
    if(z.length===6&&(+z.slice(1,3)>14||+z.slice(4)>59||+z.slice(1,3)===14&&+z.slice(4)>0))return 'Invalid';
    if(m[1].length===4){
      if(m[4].length>2||!date(a,b,c))return 'Invalid';
      return z==='Z'?'UTC':z.length===6?'Offset':'ISO';
    }
    if(m[1].length>2||m[4].length!==4)return 'Invalid';
    const md=m[2]!=='.'&&date(c,a,b),dm=date(c,b,a);
    return md&&dm?(a!==b?'Ambiguous':'Same day'):md?'Month first':dm?'Day first':'Invalid';
  }
  const opTypes=new Map(),opAllowed=new Map();
  function opField(ids,name,type){
    opTypes.set(name,type);
    for(const id of ids){
      if(!opAllowed.has(id))opAllowed.set(id,new Set());
      opAllowed.get(id).add(name);
    }
  }
  opField([1000,1001,1002],'ScanId','guid');
  opField([1000],'Idle','flag');
  opField([1000],'LowCpu','flag');
  opField([1000],'Priority','uint');
  opField([1001,1002],'Duration','duration');
  opField([1116,1117,1118,1119],'Test','eicar');
  opField([1116,1117,1118,1119],'ThreatId','uint');
  opField([1116,1117,1118,1119,2000,2001,2002,2003,2004,2005,2006,2010,2011,2012,2013,2014,5008],'Error','code');
  opField([1150,1151,1152,2014],'Platform','version');
  opField([1150,1151,1116,1117,1118,1119],'Engine','version');
  opField([1150,1116,1117,1118,1119],'Intelligence','version');
  opField([1151],'NisEngine','version');
  opField([1151],'Antivirus','version');
  opField([1151],'Antispyware','version');
  opField([1151],'Nis','version');
  opField([1151],'Rtp','flag');
  opField([1151],'OnAccess','flag');
  opField([1151],'Ioav','flag');
  opField([1151],'Behavior','flag');
  opField([1151],'AvAge','uint');
  opField([1151],'AsAge','uint');
  opField([1151],'QuickAge','uint');
  opField([1151],'FullAge','uint');
  opField([1151],'AvCreated','instant');
  opField([1151],'AsCreated','instant');
  opField([1151],'QuickStart','instant');
  opField([1151],'QuickEnd','instant');
  opField([1151],'QuickSource','uint');
  opField([1151],'FullStart','instant');
  opField([1151],'FullEnd','instant');
  opField([1151],'FullSource','uint');
  opField([1151],'ProductStatus','code');
  opField([1152],'ProcessId','uint');
  opField([1152],'DirtyShutdown','flag');
  opField([1152],'InitMs','uint');
  opField([2000,2001,2002,2003,2004,2010,2011,2012,2013],'CurrentEngine','version');
  opField([2000,2001,2002,2003,2004],'PreviousEngine','version');
  opField([2000,2001,2004,2010,2011,2012,2013],'CurrentIntelligence','version');
  opField([2000,2001,2004],'PreviousIntelligence','version');
  opField([2001,2004],'NewIntelligence','version');
  opField([2000,2001,2004,2010,2011,2012],'Family','family');
  opField([2000,2001,2004],'Update','update');
  opField([2001,2004],'Stage','stage');
  opField([2010,2011,2012],'CloudVersion','version');
  opField([2010,2011,2012],'LimitKind','units');
  opField([2010,2011,2012],'Limit','numberOrVersion');
  opField([2010,2011,2012],'Compiled','dotted');
  opField([1013],'HistoryTime','instant');
  opField([5004],'Configuration','uint');
  const opVersion=v=>registryAscii(v)&&/^[0-9]{1,10}(?:\.[0-9]{1,10}){1,4}$/.test(v);
  const opNumber=v=>registryAscii(v)&&/^(?:0|[1-9][0-9]{0,9})$/.test(v)&&+v<=4294967295;
  function opValue(name,v){
    if(!registryAscii(v))return false;
    switch(opTypes.get(name)){
      case 'numberOrVersion': return opVersion(v)||opNumber(v);
      case 'dotted': {
        const match=/^(\d\d)\.(\d\d)\.(\d\d\d\d)T(\d\d:\d\d:\d\d)$/.exec(v);
        return match&&operationalClock(match[3]+'-'+match[2]+'-'+match[1]+' '+match[4])==='ISO';
      }
      case 'version': return opVersion(v);
      case 'duration': return /^[0-9]{1,6}:[0-5][0-9]:[0-5][0-9]$/.test(v);
      case 'uint': return opNumber(v);
      case 'code': return /^0x[0-9A-F]{1,8}$/.test(v)||opNumber(v);
      case 'guid': return /^[a-f0-9]{8}(?:-[a-f0-9]{4}){3}-[a-f0-9]{12}$/.test(v)&&v!=='00000000-0000-0000-0000-000000000000';
      case 'instant': return /^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\d(?:\.\d{1,7})?Z$/.test(v)&&operationalClock(v.replace('T',' '))==='UTC';
      case 'eicar': return v==='EICAR';
      case 'flag': return /^(?:Enabled|Disabled|True|False|Aktiviert|Deaktiviert|Yes|No|On|Off|0|1)$/.test(v);
      case 'update': return /^(?:Full|Delta|Voll)$/.test(v);
      case 'stage': return /^(?:Search|Download|Install)$/.test(v);
      case 'family': return /^(?:AntiVirus|AntiSpyware|Antimalware|NIS|AV|AS)$/.test(v);
      case 'units': return /^(?:Dauer|Duration|VDM-Version|Version)$/.test(v);
    }
    return false;
  }
  function validOpFields(x,last){
    const labels=opAllowed.get(x.Id),found=new Set();
    if(typeof x.Measurements!=='string'||x.Measurements.length>2048||/[\0\r\n]/.test(x.Measurements))return false;
    let offset=0;
    for(const part of x.Measurements?x.Measurements.split(' '):[]){
      const m=/^([1-9]\d{0,2}):([A-Za-z]+)=(.+)$/.exec(part);
      if(!m||+m[1]<=offset||+m[1]>last-x.Line||!labels?.has(m[2])||found.has(m[2])||!opValue(m[2],m[3]))return false;
      offset=+m[1];found.add(m[2]);
    }
    return x.Conflicts===0||labels&&found.size<labels.size&&x.Conflicts<last-x.Line-found.size;
  }
  function validOpPath(p){
    if(!registryAscii(p)||!/^(?:Defender|Default|Policies)\\/.test(p))return false;
    const parts=p.split('\\').slice(1),leaf=parts.pop(),key=parts.length?parts.join('\\'):'.';
    return registryKey(key,false)&&registryName(leaf,key);
  }
  function changeResult(x){
    const a=x.OldState,b=x.NewState;
    if(a==='Repeated'||b==='Repeated')return 'Conflict';
    if(a==='Missing'||b==='Missing')return 'Incomplete';
    if(a==='Withheld'||b==='Withheld')return 'Withheld';
    if(a==='Blank'&&b==='Blank')return 'Both blank';
    if(a==='Blank')return 'Only new';
    if(b==='Blank')return 'Only old';
    if(lower(x.OldPath)!==lower(x.NewPath))return 'Different keys';
    if(a!==b||a==='Omitted')return 'Same key';
    return (x.OldValue===x.NewValue?'Same ':'Changed ')+lower(a);
  }
  function validOpChange(x,b,last){
    if(!b||x.SourceId!==b.SourceId||b.Line!==x.Line||x.Measurements!==''||b.OldLine!==null&&b.OldLine===b.NewLine)return false;
    let repeated=0,n=0;
    for(const key of ['Old','New']){
      const line=b[key+'Line'],state=b[key+'State'],path=b[key+'Path'],value=b[key+'Value'];
      if(state==='Missing'?line!==null:(!Number.isSafeInteger(line)||line<=x.Line||line>last))return false;
      if(line!==null)n++;
      if(state==='Repeated'){if(line>=last)return false;repeated++;}
      if(['Number','Version','Omitted'].includes(state)){
        if(!validOpPath(path)||(state==='Number'?!opNumber(value):state==='Version'?(!opVersion(value)||!/^(?:Defender|Default|Policies)\\(?:EngineVersion|PlatformVersion|ProductVersion|Features\\SenseVersion|Signature Updates\\(?:MpAiModelsVersion|AVSignatureVersion|ASSignatureVersion|NISSignatureVersion))$/i.test(path)):value!==null))return false;
      }else if(!['Missing','Blank','Withheld','Repeated'].includes(state)||path!==null||value!==null)return false;
    }
    if(repeated){
      const first=Math.min(...['Old','New'].filter(k=>b[k+'State']==='Repeated').map(k=>b[k+'Line']));
      if(x.Conflicts>last-first-Number(b.OldLine>first||b.NewLine>first))return false;
    }
    return x.Conflicts>=repeated&&!!repeated===!!x.Conflicts&&x.Conflicts<=last-x.Line-n&&b.Result===changeResult(b);
  }
  function operationalIssue(x,b){
    return x.Boundary!=='Separator'||x.Clock==='Invalid'||x.Execution==='Malformed'||x.Conflicts>0||
      ['Conflict','Incomplete'].includes(b?.Result);
  }
  function validOperationalLog(h,report){
    const files=/^(?:[^\\/]+\/)*MPOperationalEvents\.txt(?:\.bak)?$/i;
    const {Sources:s,Events:e,Changes:c}=h;
    if(h.Format!=='OperationalIndex/1'||!Array.isArray(e)||!Array.isArray(c)||c.length>e.length||e.length>50000||
        !report.CABIntelligence||!validLogSources(s,250000,500000,files)||!allLogMembers(s,report,'Defender state',files))return false;
    const nat=v=>Number.isSafeInteger(v)&&v>=0;
    let i=0,p=0,chars=0,lines=0;
    for(const f of s){
      let warnings=0,first=0,covered=0,used=0;
      lines+=f.Lines;
      while(i<e.length&&e[i]?.SourceId===f.Id){
        const x=e[i++],next=e[i],following=next?.SourceId===x.SourceId?next.Line:f.Lines+1;
        if(chars>=12000000||!['Id','Line','LastLine','Conflicts'].every(k=>nat(x[k]))||!x.Line||
            x.Id>65535||x.LastLine<x.Line||x.LastLine>f.Lines||x.LastLine-x.Line>=512||following<=x.LastLine||
            !['Information','Warning','Error','Critical','Verbose','Other'].includes(x.Level)||!x.Clock||x.Clock!==operationalClock(x.Stamp))return false;
        if(x.Execution==='Recorded'?(!nat(x.Pid)||!nat(x.Tid)||x.Pid>4294967295||x.Tid>4294967295):
            (!['Malformed','Absent'].includes(x.Execution)||x.Pid!==null||x.Tid!==null))return false;
        let last=x.LastLine;
        if(last-x.Line>=511&&!['Separator','Broken separator'].includes(x.Boundary))return false;
        switch(x.Boundary){
          case 'Separator': case 'Broken separator': if(last<=x.Line)return false;last--;break;
          case 'Next header': if(following>f.Lines||following!==last+1)return false;break;
          case 'Interrupted': if(following<=last+1)return false;break;
          case 'Block limit': if(following<=last+1||last-x.Line!==510)return false;break;
          case 'File end': if(last!==f.Lines||f.Status!=='Parsed')return false;break;
          case 'Read limit': if(!['Sampled','Failed'].includes(f.Status)||last!==f.Lines&&!(f.Limit==='Index size limit'&&last+1===f.Lines))return false;break;
          default:return false;
        }
        let b=null;
        if(x.Id===5007){
          b=c[p++];
          if(!validOpChange(x,b,last))return false;
        }else if(!validOpFields(x,last))return false;
        if(operationalIssue(x,b)){first||=x.Line;warnings++;}
        covered+=x.LastLine-x.Line+1;used++;
        chars+=x.Measurements.length+(b?.OldPath?.length||0)+(b?.NewPath?.length||0);
      }
      if(used!==f.Attempts||warnings!==f.WarningLines||first!==f.FirstWarning||f.LongLines+f.Malformed>f.Ignored||
          f.ContextOmitted||covered+f.Ignored!==f.Lines)return false;
      if(f.Status!=='Sampled'?f.Limit!==null:!(f.Limit==='Member line limit'&&f.Lines===250000||
          f.Limit==='Combined line limit'&&lines===500000||f.Limit==='Index size limit'&&(i===50000||chars>=12000000)))return false;
    }
    return i===e.length&&p===c.length;
  }
  function showOperationalLog(r){
    const {Sources:s,Events:e,Changes:c}=r.SupportBundle.OperationalLog;
    const entries=new Map(),changes=new Map(),summary=new Map(),areas=new Map();
    for(const [name,ids] of Object.entries({"Scan":[1000,1001,1002],"History":[1013],"Detection":[1116,1117,1118,1119],"Attack surface reduction":[1121,1122,1129],"Controlled folders":[1123,1124,1127,1128],"Network protection":[1125,1126],"Health":[1150,1151,1152],"Intelligence":[2000,2001,2004],"Engine":[2002,2003,2005,5008],"Platform":[2006,2007,2008,2009,2014],"Cloud intelligence":[2010,2011,2012,2013],"Real-time protection":[5000,5001,5004],"Configuration":[5007,5013]}))
      for(const id of ids)areas.set(id,name);
    const key=x=>x.SourceId+':'+x.Line,source=x=>s[x.SourceId-1];
    let amb=0,issues=0;
    for(const b of c)changes.set(key(b),b);
    const records=e.map(x=>{
      const area=areas.get(x.Id)||'Other',b=changes.get(key(x));
      entries.set(key(x),x);
      const review=operationalIssue(x,b),g=summary.get(x.Id)||{Id:x.Id,Area:area,Records:0,Errors:0,Warnings:0,Ambiguous:0,Issues:0};
      summary.set(x.Id,g);g.Records++;
      if(x.Clock==='Ambiguous'){amb++;g.Ambiguous++;}
      if(review){issues++;g.Issues++;}
      if(['Error','Critical'].includes(x.Level))g.Errors++;
      if(x.Level==='Warning')g.Warnings++;
      return {...x,Measurements:x.Measurements||null,Area:area,Review:review?'Review':'Complete',Comparison:b?.Result??null};
    });
    const details=c.map(x=>({...x,Stamp:entries.get(key(x)).Stamp,Boundary:entries.get(key(x)).Boundary}));
    const limited=s.filter(x=>['Sampled','Failed'].includes(x.Status)).length;
    main.append(el('div','metrics',
      kpi('Operational events',fmt(e.length),fmt(s.length)+' files including copies','operational'),
      kpi('Configuration',fmt(c.length),fmt(c.filter(x=>x.Result==='Changed number').length)+' numeric differences','registry'),
      kpi('Ambiguous dates',fmt(amb),'Original clocks preserved','clock'),
      kpi('Records to review',fmt(issues),fmt(limited)+' limited or unreadable logs','alert',issues||limited?'warn':'')));
    if(limited)main.append(notice('Some event exports have incomplete coverage. Check the source table for read failures and limits.'));
    main.append(notice('Dates follow the exported text. Ambiguous dates have two possible interpretations. Process and thread IDs describe event execution. They cannot establish who changed a setting.','info'));
    const inspect=item=>{
      const x=entries.get(key(item)),b=changes.get(key(x)),file=source(x);
      const body=[group('Recorded header',descriptions([['Timestamp',x.Stamp],['Clock',x.Clock],['Level',x.Level],
        ['Execution',x.Execution],['Process ID',x.Pid],['Thread ID',x.Tid],['Boundary',x.Boundary],['Repeated labels',x.Conflicts]]))];
      if(b){
        const side=k=>group(k+' value',descriptions([['Line',b[k+'Line']],['Recorded field',b[k+'Path']],['State',b[k+'State']],['Value',b[k+'Value']]]));
        body.push(group('Comparison',hint(b.Result+'. A blank or omitted field cannot establish that a setting was removed.')),side('Old'),side('New'));
      }
      if(x.Measurements){
        const pairs=x.Measurements.split(' ').map(m=>{
          const i=m.indexOf(':'),j=m.indexOf('=');
          return [m.slice(i+1,j)+' · line '+(x.Line+Number(m.slice(0,i))),m.slice(j+1)];
        });
        body.push(group('Recorded details',descriptions(pairs)));
      }
      body.push(group('Saved source',descriptions([['File',file.File],['SHA-256',file.Sha256],['First line',x.Line],['Last line',x.LastLine],['Status',file.Status]])));
      detail('Event '+x.Id+' · line '+x.Line,...body);
    };
    const list=grid('Operational records',records,[numCol('Source','SourceId'),numCol('Line','Line'),openCol('Event ID','Id',inspect),
      col('Area','Area'),col('Recorded time','Stamp'),col('Clock','Clock'),col('Level','Level'),col('Review','Review'),col('Boundary','Boundary'),
      col('Comparison','Comparison'),numCol('Last line','LastLine'),numCol('Process ID','Pid'),numCol('Thread ID','Tid'),col('Execution','Execution'),
      numCol('Repeats','Conflicts'),col('Measurements','Measurements',null,false,'path')],
      {size:15,filters:[['Operational ID',x=>x.Id],['Operational source',x=>x.SourceId],['Operational clock',x=>x.Clock],
        ['Operational level',x=>x.Level],['Event boundary',x=>x.Boundary],['Event review status',x=>x.Review]],
        sub:'Select an event ID to see recorded details and source lines. The number before each measurement is its line offset from the header.'});
    const jump=x=>{
      list.querySelector('input').value='';
      for(const field of list.querySelectorAll('select'))field.value='';
      const picker=list.querySelector('[aria-label="Operational ID"]');
      picker.value=String(x.Id);picker.dispatchEvent(new Event('change'));
      list.scrollIntoView({block:'start'});picker.focus({preventScroll:true});
    };
    main.append(grid('Operational summary',[...summary.values()],[openCol('Event ID','Id',jump),col('Area','Area'),
      numCol('Records','Records'),numCol('Errors','Errors'),numCol('Warnings','Warnings'),numCol('Ambiguous dates','Ambiguous'),numCol('Review','Issues')],
      {size:8,sub:'Choose an event ID to filter the records below. Errors include critical events. Recorded severity and parsing issues are counted separately.'}),
      list,grid('Configuration changes',details,[numCol('Source','SourceId'),numCol('Line','Line'),openCol('Comparison','Result',inspect),col('Recorded time','Stamp'),
        col('Old field','OldPath',null,false,'path'),col('Old value','OldValue'),col('New field','NewPath',null,false,'path'),col('New value','NewValue'),
        col('Old state','OldState'),col('New state','NewState'),numCol('Old line','OldLine'),numCol('New line','NewLine'),col('Boundary','Boundary')],
        {size:10,filters:[['Change comparison',x=>x.Result],['Change source',x=>x.SourceId],['Old field state',x=>x.OldState],['New field state',x=>x.NewState]],
          sub:'Event 5007 only. Values are compared within one record and only for the same key. Other payloads and private labels are omitted.'}),
      grid('Operational sources',s,[numCol('Source','Id'),col('File','File'),col('Copy','Copy'),col('Reader','Status'),col('Limit','Limit'),
        numCol('Lines','Lines'),numCol('Events','Attempts'),numCol('Ignored','Ignored'),numCol('Review','WarningLines'),numCol('First issue','FirstWarning'),
        numCol('Long','LongLines'),numCol('Malformed','Malformed'),numCol('Duplicate of','DuplicateOf'),col('SHA-256','Sha256',null,false,'path')],
        {sub:'Identical files contribute once. Different copies may overlap. Header lines are local to each file and cannot link events to the native Windows record ID.'}));
  }
