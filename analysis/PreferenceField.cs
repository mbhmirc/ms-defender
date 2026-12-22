// Canonical V1 preference fingerprints. A digest is private, especially for
// small sets of possible values. Never persist arbitrary strings or arrays.
namespace DefenderEvidence
{
    using System;
    using System.Collections.Generic;
    using System.Globalization;
    using System.IO;
    using System.Management.Automation;
    using System.Security.Cryptography;
    using System.Text;
    using System.Text.RegularExpressions;

    public sealed class PreferenceField
    {
        public string Name,Type,Shape,Digest,ContentDigest;
        public int? Count;
        public bool? Value;

        static readonly CultureInfo inv=CultureInfo.InvariantCulture;
        static readonly Encoding utf8=new UTF8Encoding(false,true);
        static readonly Regex numeric=new Regex(@"\A[SU]Int(?:8|16|32|64)\z");
        static readonly Regex validType=new Regex(@"\A(?:[SU]Int(?:8|16|32|64)|Boolean|String|DateTime|Real32|Real64|Char16|Instance|Reference|Unknown)(?:Array)?\z");
        static readonly Regex validName=new Regex(@"\A[A-Za-z][A-Za-z0-9_]{0,127}\z");
        static readonly Regex hex=new Regex(@"\A[A-F0-9]{64}\z");
        internal static bool IsHash(string text) { return text!=null && hex.IsMatch(text); }
        internal static string Hash(string value)
        {
            using (var h=SHA256.Create())
                return BitConverter.ToString(h.ComputeHash(utf8.GetBytes("value:"+value))).Replace("-","");
        }
        static readonly string yes=Hash("true"),no=Hash("false"),nil=Hash("null"),omitted=Hash(""),empty=Hash("[]");
        static void Check(bool ok) { if (!ok) throw new InvalidDataException("Invalid preference field."); }
        static string Quote(string text)
        {
            if (text.Length>65536) return null;
            var result=new StringBuilder(text.Length+2);
            result.Append('"');
            foreach (char c in text)
            {
                switch (c)
                {
                    case '"': result.Append("\\\"");break;
                    case '\\': result.Append("\\\\");break;
                    case '\r': result.Append("\\r");break;
                    case '\n': result.Append("\\n");break;
                    case '\b': result.Append("\\b");break;
                    case '\f': result.Append("\\f");break;
                    case '\t': result.Append("\\t");break;
                    default:
                        if (c<32) result.Append("\\u").Append(((int)c).ToString("x4",inv));
                        else result.Append(c);
                        break;
                }
            }
            return result.Append('"').ToString();
        }
        static string Scalar(string type,object v,out string shape)
        {
            shape=null;
            if (v is string && type=="String") { shape="Text";return Quote((string)v); }
            if (v is bool && type=="Boolean") { shape="Boolean";return (bool)v?"true":"false"; }
            if (v is TimeSpan && type=="DateTime") { shape="Interval";return "ticks="+((TimeSpan)v).Ticks.ToString(inv); }
            if (v is DateTime && type=="DateTime")
            {
                var t=(DateTime)v;
                shape="DateTime";
                return "date="+(t.Kind==DateTimeKind.Unspecified?"local:":"utc:")+
                    (t.Kind==DateTimeKind.Unspecified?t:t.ToUniversalTime()).Ticks.ToString(inv);
            }
            if (numeric.IsMatch(type) && (v is byte || v is sbyte || v is ushort || v is short ||
                v is uint || v is int || v is ulong || v is long))
            {
                shape="Integer";
                return Convert.ToString(v,inv);
            }
            return null;
        }
        // Array order matters for related settings. Also retain a multiset
        // fingerprint to distinguish pure reorder from membership changes.
        static void Fingerprint(PreferenceField f,object raw)
        {
            if (raw is PSObject) raw=((PSObject)raw).BaseObject;
            if (raw==null) { f.Shape="Null";f.Digest=nil;return; }
            var list=raw as Array;
            if (list!=null && list.Rank==1 && f.Type.EndsWith("Array",StringComparison.Ordinal) && list.Length<=65536)
            {
                var parts=new string[list.Length];
                string itemType=f.Type.Substring(0,f.Type.Length-5);
                int budget=2097152;
                for (int i=0;i<parts.Length;i++)
                {
                    object v=list.GetValue(i);
                    string itemShape;
                    if (v is PSObject) v=((PSObject)v).BaseObject;
                    string item=v==null?"null":Scalar(itemType,v,out itemShape);
                    if (item==null || (budget-=item.Length+1)<0) return;
                    parts[i]=item;
                }
                string digest=Hash("["+String.Join(",",parts)+"]");
                Array.Sort(parts,StringComparer.Ordinal);
                f.ContentDigest=Hash("["+String.Join(",",parts)+"]");
                f.Digest=digest;
                f.Shape="Array"; f.Count=list.Length;
                return;
            }
            string shape;
            string scalar=Scalar(f.Type,raw,out shape);
            if (scalar==null) return;
            f.Digest=Hash(scalar);
            f.Shape=shape;
            if (raw is bool) f.Value=(bool)raw;
        }
        public static PreferenceField Capture(string name,string type,object raw)
        {
            var f=new PreferenceField{Name=name,Type=type,Shape="Unsupported"};
            if (type==null || !validType.IsMatch(type)) f.Type="Unknown";
            try { Fingerprint(f,raw); }
            catch (EncoderFallbackException) { f.Shape="Unsupported"; }
            f.Validate("Snapshot");
            return f;
        }
        public static PreferenceField Legacy(string name,string digest,string format)
        {
            var f=new PreferenceField{Name=name,Type="Legacy",Shape="Digest",Digest=digest};
            if (digest==yes || digest==no) { f.Shape="Boolean";f.Value=digest==yes; }
            else if (digest==(format=="WindowsPowerShellGuard"?omitted:nil)) f.Shape="Null";
            f.Validate(format);
            return f;
        }
        internal void Validate(string format)
        {
            Check(Name!=null && validName.IsMatch(Name) && Type!=null);
            foreach (string key in new[]{"EnableFileHashComputation","PromptEvidenceCollection"})
                Check(!String.Equals(Name,key,StringComparison.OrdinalIgnoreCase) || Name==key);
            bool typed=format=="Snapshot";
            Check(typed?validType.IsMatch(Type):Type=="Legacy");
            Check((Shape=="Boolean")==Value.HasValue);
            if (Shape=="Boolean") Check((!typed || Type=="Boolean") && Digest==(Value.Value?yes:no));
            if (Shape=="Array")
            {
                Check(typed && Type.EndsWith("Array",StringComparison.Ordinal) && Count.HasValue && Count.Value<=65536 &&
                    Count.Value>=0 && IsHash(Digest) && IsHash(ContentDigest) &&
                    Digest!=nil && Digest!=omitted && Digest!=yes && Digest!=no &&
                    ContentDigest!=nil && ContentDigest!=omitted && ContentDigest!=yes && ContentDigest!=no &&
                    (Count.Value==0)==(Digest==empty) && (Count.Value==0)==(ContentDigest==empty) &&
                    (Count.Value>1 || Digest==ContentDigest));
                return;
            }
            Check(!Count.HasValue && ContentDigest==null);
            if (Shape=="Unsupported") { Check(typed && Digest==null);return; }
            Check(IsHash(Digest));
            if (Shape=="Null") { Check(Digest==(format=="WindowsPowerShellGuard"?omitted:nil));return; }
            if (Shape=="Boolean") return;
            Check(Digest!=nil && Digest!=omitted && Digest!=yes && Digest!=no && (!typed || Digest!=empty));
            Check(typed?(Shape=="Text" && Type=="String" || Shape=="Integer" && numeric.IsMatch(Type) ||
                (Shape=="DateTime" || Shape=="Interval") && Type=="DateTime"):Shape=="Digest");
        }
    }
}
