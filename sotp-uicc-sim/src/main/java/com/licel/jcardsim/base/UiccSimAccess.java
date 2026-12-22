package com.licel.jcardsim.base;

import javacard.framework.AID;
import javacard.framework.Applet;

/**
 * The few jCardSim internals the toolkit simulator needs: the applet instance behind an AID (the framework calls
 * its toolkit interface directly, as a card OS does) and binding the simulator's runtime to the worker thread that
 * runs processToolkit (jCardSim keeps its runtime in a thread-local). Lives in jCardSim's package for access only.
 */
public final class UiccSimAccess {
    private UiccSimAccess() {}

    public static SimulatorRuntime runtime(Simulator sim) {
        return sim.runtime;
    }

    public static Applet applet(Simulator sim, AID aid) {
        return sim.runtime.getApplet(aid);
    }

    public static void bind(SimulatorRuntime runtime) {
        SimulatorSystem.setCurrentInstance(runtime);
    }
}
