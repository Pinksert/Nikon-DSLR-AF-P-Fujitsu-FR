import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.*;
import ghidra.program.model.lang.Register;
import java.io.*;
import java.math.BigInteger;

public class DisasM16 extends GhidraScript {
    @Override
    public void run() throws Exception {
        String[] args = getScriptArgs();
        long start = Long.decode(args[0]);
        long end = Long.decode(args[1]);
        String out = args.length > 2 ? args[2] : "D:/Documents/Workbuddy/gh/out/m16.txt";
        int mode = args.length > 3 ? Integer.parseInt(args[3]) : 1;
        Address s = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(start);
        Address e = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(end);
        Register isa = currentProgram.getProgramContext().getRegister("ISA_MODE");
        if (isa == null) {
            for (Register r : currentProgram.getLanguage().getContextRegisters()) {
                println("CTXREG: " + r.getName());
            }
            return;
        }
        currentProgram.getListing().clearCodeUnits(s, e, false);
        currentProgram.getProgramContext().setValue(isa, s, e, BigInteger.valueOf(mode));
        PrintWriter pw = new PrintWriter(new BufferedWriter(new FileWriter(out)));
        Address a = s;
        Address endA = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(end - 4);
        int cnt = 0;
        while (a.compareTo(endA) <= 0) {
            try {
                disassemble(a);
            } catch (Exception ex) {
                // ignore
            }
            Instruction ins = currentProgram.getListing().getInstructionAt(a);
            if (ins == null) {
                pw.printf("%08x  <undecoded>%n", a.getOffset());
                a = a.add(2);
            } else {
                byte[] bytes = ins.getBytes();
                StringBuilder sb = new StringBuilder();
                for (byte b : bytes) sb.append(String.format("%02x", b));
                Function f = currentProgram.getFunctionManager().getFunctionContaining(a);
                String fl = (f != null && f.getEntryPoint().equals(a)) ? "  ; FUNC " + f.getName() : "";
                pw.printf("%08x  %-10s %s%s%n", a.getOffset(), sb.toString(), ins.toString(), fl);
                int len = ins.getLength();
                if (len <= 0) len = 2;
                a = a.add(len);
            }
            cnt++;
            if (cnt > 200000) break;
        }
        pw.close();
        println("DisasM16 mode=" + mode + " -> " + out + " (" + cnt + " items)");
    }
}
