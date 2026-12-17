import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.*;
import java.io.*;

public class DumpFuncInsns extends GhidraScript {
    @Override
    public void run() throws Exception {
        String out = getScriptArgs()[0];
        FunctionManager fm = currentProgram.getFunctionManager();
        Listing lst = currentProgram.getListing();
        PrintWriter pw = new PrintWriter(new BufferedWriter(new FileWriter(out)));
        int nf = 0, ni = 0;
        for (Function f : fm.getFunctions(true)) {
            Address s = f.getEntryPoint();
            AddressSetView body = f.getBody();
            StringBuilder sb = new StringBuilder();
            int n = 0;
            InstructionIterator it = lst.getInstructions(body, true);
            while (it.hasNext()) {
                Instruction ins = it.next();
                String m = ins.getMnemonicString();
                if (m == null) m = "?";
                sb.append(m).append(' ');
                n++;
            }
            pw.printf("%08x\t%d\t%d\t%s%n", s.getOffset(), (int) body.getNumAddresses(), n, sb.toString().trim());
            nf++;
            ni += n;
        }
        pw.close();
        println("DumpFuncInsns: " + nf + " funcs, " + ni + " insns -> " + out);
    }
}
