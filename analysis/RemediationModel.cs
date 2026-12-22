// Public, deliberately narrow projection of saved assessment history.
// Strings are either supplied labels or calendar days, never hyperlinks.
namespace DefenderEvidence
{
    public sealed class ReviewSummary
    {
        public int AssessmentRows, MachineRows, SoftwareRows, FutureRows, FutureMachines, FutureSoftware, SpanningRows;
        public int Devices, NameOnlyDevices, Machines, MachinesWithoutAssessments, UnmatchedDevices, DeviceConflicts;
        public int Installations, EndedInstallations, InventoryConflicts;
        public int DistinctFindings, Tracked, OutsideEndpoints, Omitted, OmittedDevices, OmittedInstallations, OmittedActions;
        public int Baseline, Comparison, BaselineDevices, ComparisonDevices, BaselineOnlyDevices, ComparisonOnlyDevices;
        public int NewlyObserved, Continuing, Reappeared, LaterActivity, NoFollowUp;
        public int BaselineObservations, ComparisonObservations, Carried, Spanning, Known, ExploitReported, Ended, Critical, High;
        public int Conflicts, Actions, Priorities;
        public long DecodedBytes;
        public bool SizeLimited;
    }

    public sealed class ReviewDay
    {
        public string Date;
        public int Active, InSpan, Carried, StartingRows, EndingRows, Entered, Left;
    }

    public abstract class ReviewDeviceFields
    {
        public string DeviceId, Device, Identity, Group, Platform, Activity;
        public string[] Tags;
        public bool Machine, DeviceConflict;

        internal void Identify(ReviewAsset d)
        {
            DeviceId=d.Id; Identity=d.Identity;
            Device=(d.Conflict?null:d.Name)??d.Id;
            DeviceConflict=d.Conflict; Machine=d.Machine; Activity=AssessmentDate.Label(d.Activity);
            Tags=d.Conflict?new string[0]:d.Tags;
            if (!d.Conflict) { Group=d.Group; Platform=d.Platform; }
        }
    }

    public sealed class ReviewDevice : ReviewDeviceFields
    {
        public int Baseline, Comparison, AssessmentRows, Installed, Ended, Carried;
        public ReviewDevice() {}
        internal ReviewDevice(ReviewAsset d)
        {
            Identify(d); Baseline=d.Before; Comparison=d.Now; AssessmentRows=d.Records;
            Installed=d.Installed; Ended=d.Ended; Carried=d.Carried;
        }
    }

    public class ReviewInstallation : ReviewDeviceFields
    {
        public string Vendor, Software, Version, SupportStatus, SupportEnd, Support;

        internal void Describe(ReviewAsset device,ReviewProduct product,string status,ReviewSupport support)
        {
            Identify(device);
            Vendor=product.Vendor; Software=product.Software; Version=product.Version; Support=status;
            if (support!=null && !support.Conflict)
            {
                SupportStatus=support.Status; SupportEnd=AssessmentDate.Label(support.End);
            }
        }
    }

    public sealed class ReviewFinding : ReviewInstallation
    {
        public int Input, Row, AgeDays, DaysSinceSeen, Records, Action;
        public string CVE, Severity, State, First, Last, LatestObservation, Update, UpdateId, KnownDate, Evidence;
        public bool AtBaseline, AtComparison, Conflict, Priority;
        public bool? Available, Known, ExploitReported;
        public double? Epss;
    }

    public sealed class ReviewAction
    {
        public int Action, Findings, Devices, Cves, Critical, High, Known, ExploitReported, Ended, Carried, Priorities;
        public string Vendor, Software, Version, Update, UpdateId;
        public bool? Available;
        public double? MaxEpss;
        internal readonly HashSet<int> Assets=new HashSet<int>();
        internal readonly HashSet<string> Issues=new HashSet<string>();
    }

    public sealed class ReviewResult
    {
        public ReviewSummary Summary;
        public ReviewDay[] Days;
        public ReviewDevice[] Devices;
        public ReviewInstallation[] Inventory;
        public ReviewFinding[] Findings;
        public ReviewAction[] Actions;
    }
}
