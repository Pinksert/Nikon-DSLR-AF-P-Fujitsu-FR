import ghidra.app.script.GhidraScript;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.*;
import java.io.*;

/** args: <sitesFile> <outFile> [before] [after]
 *  sitesFile: one hex address per line.
 *  For each site, disassemble [site-before, site+after] and dump instructions. */
public class DisasSites extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] a = getScriptArgs();
        long before = a.length > 2 ? Long.decode(a[2]) : 0x30;
        long after = a.length > 3 ? Long.decode(a[3]) : 0x50;
        PrintWriter pw = new PrintWriter(new BufferedWriter(new FileWriter(a[1])));
        BufferedReader br = new BufferedReader(new FileReader(a[0]));
        String line;
        while ((line = br.readLine()) != null) {
            line = line.trim();
            if (line.isEmpty() || line.startsWith("#")) continue;
            long site = Long.parseLong(line, 16);
            Address s = toAddr(site - before);
            Address e = toAddr(site + after);
            AddressSet set = new AddressSet(s, e);
            DisassembleCommand cmd = new DisassembleCommand(set, null, true);
            cmd.applyTo(currentProgram, monitor);
            pw.printf("==== site %08x ====%n", site);
            InstructionIterator it = currentProgram.getListing().getInstructions(new AddressSet(s, e), true);
            while (it.hasNext()) {
                Instruction ins = it.next();
                pw.printf("%s  %-34s %s%n", ins.getAddress().toString(), ins.toString(),
                        ins.getAddress().getOffset() == site ? "<<< REF" : "");
            }
        }
        br.close();
        pw.close();
        println("DisasSites done -> " + a[1]);
    }
}
