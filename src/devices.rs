//! Siemens order numbers (MLFB) of S7-1200/1500 controllers and their module
//! names, as s7commplus `devices.py` lists them.
//!
//! The PAOM string a PLC reports in its ServerSessionVersion carries the order number
//! (`1;6ES7 215-1AG40-0XB0;V4.2`). s7commplus checks the table against an export of
//! TIA Portal V21.1's device catalog; it is not verified against a live PLC, except
//! `6ES7 512-1SM03-0AB0`, which a CPU 1512SP F-1 PN (FW V4.1) reported as
//! `1;6ES7 512-1SM03-0AB0;V4.1`.

use alloc::string::{String, ToString};

/// Order number to module name: S7-1200 (and G2) and S7-1500 controllers, their SIPLUS
/// and SIPLUS RAIL variants, the ET 200SP and ET 200pro CPUs, the drive and software
/// controllers and PLCSIM, sorted by order number.
pub const DEVICE_NAMES: &[(&str, &str)] = &[
    ("6AG1 212-1AE40-2XB0", "CPU 1212C DC/DC/DC SIPLUS"),
    ("6AG1 212-1AE40-4XB0", "CPU 1212C DC/DC/DC SIPLUS"),
    ("6AG1 212-1BE40-2XB0", "CPU 1212C AC/DC/Rly SIPLUS"),
    ("6AG1 212-1BE40-4XB0", "CPU 1212C AC/DC/Rly SIPLUS"),
    ("6AG1 212-1HE40-2XB0", "CPU 1212C DC/DC/Rly SIPLUS"),
    ("6AG1 212-1HE40-4XB0", "CPU 1212C DC/DC/Rly SIPLUS"),
    ("6AG1 214-1AF40-5XB0", "CPU 1214FC DC/DC/DC SIPLUS"),
    ("6AG1 214-1AF50-2XB0", "CPU 1214FC DC/DC/DC SIPLUS"),
    ("6AG1 214-1AG40-2XB0", "CPU 1214C DC/DC/DC SIPLUS"),
    ("6AG1 214-1AG40-4XB0", "CPU 1214C DC/DC/DC SIPLUS"),
    ("6AG1 214-1AG40-5XB0", "CPU 1214C DC/DC/DC SIPLUS"),
    ("6AG1 214-1AH50-7XB0", "CPU 1214C DC/DC/DC SIPLUS"),
    ("6AG1 214-1BG40-2XB0", "CPU 1214C AC/DC/Rly SIPLUS"),
    ("6AG1 214-1BG40-4XB0", "CPU 1214C AC/DC/Rly SIPLUS"),
    ("6AG1 214-1BG40-5XB0", "CPU 1214C AC/DC/Rly SIPLUS"),
    ("6AG1 214-1BH50-7XB0", "CPU 1214C AC/DC/Rly SIPLUS"),
    ("6AG1 214-1HF40-5XB0", "CPU 1214FC DC/DC/Rly SIPLUS"),
    ("6AG1 214-1HF50-2XB0", "CPU 1214FC DC/DC/RLY SIPLUS"),
    ("6AG1 214-1HG40-2XB0", "CPU 1214C DC/DC/Rly SIPLUS"),
    ("6AG1 214-1HG40-4XB0", "CPU 1214C DC/DC/Rly SIPLUS"),
    ("6AG1 214-1HG40-5XB0", "CPU 1214C DC/DC/Rly SIPLUS"),
    ("6AG1 214-1HH50-7XB0", "CPU 1214C DC/DC/Rly SIPLUS"),
    ("6AG1 215-1AF40-5XB0", "CPU 1215FC DC/DC/DC SIPLUS"),
    ("6AG1 215-1AG40-2XB0", "CPU 1215C DC/DC/DC SIPLUS"),
    ("6AG1 215-1AG40-4XB0", "CPU 1215C DC/DC/DC SIPLUS"),
    ("6AG1 215-1AG40-5XB0", "CPU 1215C DC/DC/DC SIPLUS"),
    ("6AG1 215-1BG40-2XB0", "CPU 1215C AC/DC/Rly SIPLUS"),
    ("6AG1 215-1BG40-4XB0", "CPU 1215C AC/DC/Rly SIPLUS"),
    ("6AG1 215-1BG40-5XB0", "CPU 1215C AC/DC/Rly SIPLUS"),
    ("6AG1 215-1HG40-2XB0", "CPU 1215C DC/DC/Rly SIPLUS"),
    ("6AG1 215-1HG40-4XB0", "CPU 1215C DC/DC/Rly SIPLUS"),
    ("6AG1 215-1HG40-5XB0", "CPU 1215C DC/DC/Rly SIPLUS"),
    ("6AG1 217-1AG40-2XB0", "CPU 1217C DC/DC/DC SIPLUS"),
    ("6AG1 217-1AG40-5XB0", "CPU 1217C DC/DC/DC SIPLUS"),
    ("6AG1 510-1DJ01-2AB0", "CPU 1510SP-1 PN SIPLUS"),
    ("6AG1 510-1DJ01-7AB0", "CPU 1510SP-1 PN SIPLUS"),
    ("6AG1 510-1DK03-2AB0", "CPU 1510SP-1 PN SIPLUS"),
    ("6AG1 510-1DK03-7AB0", "CPU 1510SP-1 PN SIPLUS"),
    ("6AG1 510-1SJ01-2AB0", "CPU 1510SP F-1 PN SIPLUS"),
    ("6AG1 510-1SK03-2AB0", "CPU 1510SP F-1 PN SIPLUS"),
    ("6AG1 511-1AK00-2AB0", "CPU 1511-1 PN SIPLUS"),
    ("6AG1 511-1AK00-7AB0", "CPU 1511-1 PN SIPLUS"),
    ("6AG1 511-1AK01-2AB0", "CPU 1511-1 PN SIPLUS"),
    ("6AG1 511-1AK01-7AB0", "CPU 1511-1 PN SIPLUS"),
    ("6AG1 511-1AK02-2AB0", "CPU 1511-1 PN SIPLUS"),
    ("6AG1 511-1AK02-7AB0", "CPU 1511-1 PN SIPLUS"),
    ("6AG1 511-1AL03-2AB0", "CPU 1511-1 PN SIPLUS"),
    ("6AG1 511-1AL03-7AB0", "CPU 1511-1 PN SIPLUS"),
    ("6AG1 511-1FK01-2AB0", "CPU 1511F-1 PN SIPLUS"),
    ("6AG1 511-1FK02-2AB0", "CPU 1511F-1 PN SIPLUS"),
    ("6AG1 511-1FL03-2AB0", "CPU 1511F-1 PN SIPLUS"),
    ("6AG1 512-1DK01-2AB0", "CPU 1512SP-1 PN SIPLUS"),
    ("6AG1 512-1DK01-7AB0", "CPU 1512SP-1 PN SIPLUS"),
    ("6AG1 512-1DM03-2AB0", "CPU 1512SP-1 PN SIPLUS"),
    ("6AG1 512-1DM03-7AB0", "CPU 1512SP-1 PN SIPLUS"),
    ("6AG1 512-1SK01-2AB0", "CPU 1512SP F-1 PN SIPLUS"),
    ("6AG1 512-1SK01-7AB0", "CPU 1512SP F-1 PN SIPLUS"),
    ("6AG1 512-1SM03-2AB0", "CPU 1512SP F-1 PN SIPLUS"),
    ("6AG1 512-1SM03-7AB0", "CPU 1512SP F-1 PN SIPLUS"),
    ("6AG1 513-1AL00-2AB0", "CPU 1513-1 PN SIPLUS"),
    ("6AG1 513-1AL00-7AB0", "CPU 1513-1 PN SIPLUS"),
    ("6AG1 513-1AL01-2AB0", "CPU 1513-1 PN SIPLUS"),
    ("6AG1 513-1AL01-7AB0", "CPU 1513-1 PN SIPLUS"),
    ("6AG1 513-1AL02-2AB0", "CPU 1513-1 PN SIPLUS"),
    ("6AG1 513-1AL02-7AB0", "CPU 1513-1 PN SIPLUS"),
    ("6AG1 513-1AM03-2AB0", "CPU 1513-1 PN SIPLUS"),
    ("6AG1 513-1AM03-7AB0", "CPU 1513-1 PN SIPLUS"),
    ("6AG1 513-1FL01-2AB0", "CPU 1513F-1 PN SIPLUS"),
    ("6AG1 513-1FL02-2AB0", "CPU 1513F-1 PN SIPLUS"),
    ("6AG1 513-1FM03-2AB0", "CPU 1513F-1 PN SIPLUS"),
    ("6AG1 515-2FM01-2AB0", "CPU 1515F-2 PN SIPLUS"),
    ("6AG1 515-2FM02-2AB0", "CPU 1515F-2 PN SIPLUS"),
    ("6AG1 515-2FN03-2AB0", "CPU 1515F-2 PN SIPLUS"),
    ("6AG1 515-2RM00-7AB0", "CPU 1515R-2 PN SIPLUS"),
    ("6AG1 515-2RN03-7AB0", "CPU 1515R-2 PN SIPLUS"),
    ("6AG1 516-3AN00-2AB0", "CPU 1516-3 PN/DP SIPLUS"),
    ("6AG1 516-3AN00-7AB0", "CPU 1516-3 PN/DP SIPLUS"),
    ("6AG1 516-3AN01-2AB0", "CPU 1516-3 PN/DP SIPLUS"),
    ("6AG1 516-3AN01-7AB0", "CPU 1516-3 PN/DP SIPLUS"),
    ("6AG1 516-3AN02-2AB0", "CPU 1516-3 PN/DP SIPLUS"),
    ("6AG1 516-3AN02-7AB0", "CPU 1516-3 PN/DP SIPLUS"),
    ("6AG1 516-3AP03-2AB0", "CPU 1516-3 PN/DP SIPLUS"),
    ("6AG1 516-3AP03-7AB0", "CPU 1516-3 PN/DP SIPLUS"),
    ("6AG1 516-3FN01-2AB0", "CPU 1516F-3 PN/DP SIPLUS"),
    ("6AG1 516-3FN02-2AB0", "CPU 1516F-3 PN/DP SIPLUS"),
    ("6AG1 516-3FP03-2AB0", "CPU 1516F-3 PN/DP SIPLUS"),
    ("6AG1 517-3HP00-4AB0", "CPU 1517H-3 PN SIPLUS"),
    ("6AG1 517-4HQ10-4AB0", "CPU 1517H-4 PN SIPLUS"),
    ("6AG1 518-3AT10-4AB0", "CPU 1518-3 PN SIPLUS"),
    ("6AG1 518-3FT10-4AB0", "CPU 1518F-3 PN SIPLUS"),
    ("6AG1 518-4AP00-4AB0", "CPU 1518-4 PN/DP SIPLUS"),
    ("6AG1 518-4AX00-4AB0", "CPU 1518-4 PN/DP MFP SIPLUS"),
    ("6AG1 518-4FP00-4AB0", "CPU 1518F-4 PN/DP SIPLUS"),
    ("6AG1 518-4JP00-4AB0", "CPU 1518HF-4 PN SIPLUS"),
    ("6AG1 518-4JT10-4AB0", "CPU 1518HF-4 PN SIPLUS"),
    ("6AG2 212-1AE40-1XB0", "CPU 1212C DC/DC/DC SIPLUS RAIL"),
    ("6AG2 214-1AF50-2XB0", "CPU 1214FC DC/DC/DC SIPLUS RAIL"),
    ("6AG2 214-1AG40-1XB0", "CPU 1214C DC/DC/DC SIPLUS RAIL"),
    ("6AG2 214-1AH50-4XB0", "CPU 1214C DC/DC/DC SIPLUS RAIL"),
    ("6AG2 214-1HF50-2XB0", "CPU 1214FC DC/DC/RLY SIPLUS RAIL"),
    ("6AG2 214-1HH50-4XB0", "CPU 1214C DC/DC/Rly SIPLUS RAIL"),
    ("6AG2 510-1DJ01-1AB0", "CPU 1510SP-1 PN SIPLUS RAIL"),
    ("6AG2 510-1DJ01-4AB0", "CPU 1510SP-1 PN SIPLUS RAIL"),
    ("6AG2 510-1DK03-1AB0", "CPU 1510SP-1 PN SIPLUS RAIL"),
    ("6AG2 510-1DK03-4AB0", "CPU 1510SP-1 PN SIPLUS RAIL"),
    ("6AG2 510-1SJ01-1AB0", "CPU 1510SP F-1 PN SIPLUS RAIL"),
    ("6AG2 510-1SK03-1AB0", "CPU 1510SP F-1 PN SIPLUS RAIL"),
    ("6AG2 511-1AK01-1AB0", "CPU 1511-1 PN SIPLUS RAIL"),
    ("6AG2 511-1AK01-4AB0", "CPU 1511-1 PN SIPLUS RAIL"),
    ("6AG2 511-1AK02-1AB0", "CPU 1511-1 PN SIPLUS RAIL"),
    ("6AG2 511-1AK02-4AB0", "CPU 1511-1 PN SIPLUS RAIL"),
    ("6AG2 511-1AL03-1AB0", "CPU 1511-1 PN SIPLUS RAIL"),
    ("6AG2 511-1AL03-4AB0", "CPU 1511-1 PN SIPLUS RAIL"),
    ("6AG2 512-1DK01-1AB0", "CPU 1512SP-1 PN SIPLUS RAIL"),
    ("6AG2 512-1DK01-4AB0", "CPU 1512SP-1 PN SIPLUS RAIL"),
    ("6AG2 512-1DM03-1AB0", "CPU 1512SP-1 PN SIPLUS RAIL"),
    ("6AG2 512-1DM03-4AB0", "CPU 1512SP-1 PN SIPLUS RAIL"),
    ("6AG2 512-1SK01-1AB0", "CPU 1512SP F-1 PN SIPLUS RAIL"),
    ("6AG2 512-1SK01-4AB0", "CPU 1512SP F-1 PN SIPLUS RAIL"),
    ("6AG2 512-1SM03-1AB0", "CPU 1512SP F-1 PN SIPLUS RAIL"),
    ("6AG2 512-1SM03-4AB0", "CPU 1512SP F-1 PN SIPLUS RAIL"),
    ("6AG2 515-2FM01-2AB0", "CPU 1515F-2 PN SIPLUS RAIL"),
    ("6AG2 515-2FM02-4AB0", "CPU 1515F-2 PN SIPLUS RAIL"),
    ("6AG2 515-2FN03-4AB0", "CPU 1515F-2 PN SIPLUS RAIL"),
    ("6AG2 515-2RM00-4AB0", "CPU 1515R-2 PN SIPLUS RAIL"),
    ("6AG2 515-2RN03-4AB0", "CPU 1515R-2 PN SIPLUS RAIL"),
    ("6AG2 516-3AN01-4AB0", "CPU 1516-3 PN/DP SIPLUS RAIL"),
    ("6AG2 516-3AN02-4AB0", "CPU 1516-3 PN/DP SIPLUS RAIL"),
    ("6AG2 516-3AP03-4AB0", "CPU 1516-3 PN/DP SIPLUS RAIL"),
    ("6AG2 516-3FN01-1AB0", "CPU 1516F-3 PN/DP SIPLUS RAIL"),
    ("6AG2 516-3FN02-2AB0", "CPU 1516F-3 PN/DP SIPLUS RAIL"),
    ("6AG2 516-3FN02-4AB0", "CPU 1516F-3 PN/DP SIPLUS RAIL"),
    ("6AG2 516-3FP03-2AB0", "CPU 1516F-3 PN/DP SIPLUS RAIL"),
    ("6AG2 516-3FP03-4AB0", "CPU 1516F-3 PN/DP SIPLUS RAIL"),
    ("6ES7 211-1AD30-0XB0", "CPU 1211C DC/DC/DC"),
    ("6ES7 211-1AE31-0XB0", "CPU 1211C DC/DC/DC"),
    ("6ES7 211-1AE40-0XB0", "CPU 1211C DC/DC/DC"),
    ("6ES7 211-1BD30-0XB0", "CPU 1211C AC/DC/Rly"),
    ("6ES7 211-1BE31-0XB0", "CPU 1211C AC/DC/Rly"),
    ("6ES7 211-1BE40-0XB0", "CPU 1211C AC/DC/Rly"),
    ("6ES7 211-1HD30-0XB0", "CPU 1211C DC/DC/Rly"),
    ("6ES7 211-1HE31-0XB0", "CPU 1211C DC/DC/Rly"),
    ("6ES7 211-1HE40-0XB0", "CPU 1211C DC/DC/Rly"),
    ("6ES7 212-1AD30-0XB0", "CPU 1212C DC/DC/DC"),
    ("6ES7 212-1AE31-0XB0", "CPU 1212C DC/DC/DC"),
    ("6ES7 212-1AE40-0XB0", "CPU 1212C DC/DC/DC"),
    ("6ES7 212-1AF40-0XB0", "CPU 1212FC DC/DC/DC"),
    ("6ES7 212-1AF50-0XB0", "CPU 1212FC DC/DC/DC"),
    ("6ES7 212-1AG50-0XB0", "CPU 1212C DC/DC/DC"),
    ("6ES7 212-1BD30-0XB0", "CPU 1212C AC/DC/Rly"),
    ("6ES7 212-1BE31-0XB0", "CPU 1212C AC/DC/Rly"),
    ("6ES7 212-1BE40-0XB0", "CPU 1212C AC/DC/Rly"),
    ("6ES7 212-1BG50-0XB0", "CPU 1212C AC/DC/Rly"),
    ("6ES7 212-1HD30-0XB0", "CPU 1212C DC/DC/Rly"),
    ("6ES7 212-1HE31-0XB0", "CPU 1212C DC/DC/Rly"),
    ("6ES7 212-1HE40-0XB0", "CPU 1212C DC/DC/Rly"),
    ("6ES7 212-1HF40-0XB0", "CPU 1212FC DC/DC/RLY"),
    ("6ES7 212-1HF50-0XB0", "CPU 1212FC DC/DC/RLY"),
    ("6ES7 212-1HG50-0XB0", "CPU 1212C DC/DC/RLY"),
    ("6ES7 214-1AE30-0XB0", "CPU 1214C DC/DC/DC"),
    ("6ES7 214-1AF40-0XB0", "CPU 1214FC DC/DC/DC"),
    ("6ES7 214-1AF50-0XB0", "CPU 1214FC DC/DC/DC"),
    ("6ES7 214-1AG31-0XB0", "CPU 1214C DC/DC/DC"),
    ("6ES7 214-1AG40-0XB0", "CPU 1214C DC/DC/DC"),
    ("6ES7 214-1AH50-0XB0", "CPU 1214C DC/DC/DC"),
    ("6ES7 214-1BE30-0XB0", "CPU 1214C AC/DC/Rly"),
    ("6ES7 214-1BG31-0XB0", "CPU 1214C AC/DC/Rly"),
    ("6ES7 214-1BG40-0XB0", "CPU 1214C AC/DC/Rly"),
    ("6ES7 214-1BH50-0XB0", "CPU 1214C AC/DC/Rly"),
    ("6ES7 214-1HE30-0XB0", "CPU 1214C DC/DC/Rly"),
    ("6ES7 214-1HF40-0XB0", "CPU 1214FC DC/DC/RLY"),
    ("6ES7 214-1HF50-0XB0", "CPU 1214FC DC/DC/RLY"),
    ("6ES7 214-1HG31-0XB0", "CPU 1214C DC/DC/Rly"),
    ("6ES7 214-1HG40-0XB0", "CPU 1214C DC/DC/Rly"),
    ("6ES7 214-1HH50-0XB0", "CPU 1214C DC/DC/Rly"),
    ("6ES7 215-1AF40-0XB0", "CPU 1215FC DC/DC/DC"),
    ("6ES7 215-1AG31-0XB0", "CPU 1215C DC/DC/DC"),
    ("6ES7 215-1AG40-0XB0", "CPU 1215C DC/DC/DC"),
    ("6ES7 215-1BG31-0XB0", "CPU 1215C AC/DC/Rly"),
    ("6ES7 215-1BG40-0XB0", "CPU 1215C AC/DC/Rly"),
    ("6ES7 215-1HF40-0XB0", "CPU 1215FC DC/DC/RLY"),
    ("6ES7 215-1HG31-0XB0", "CPU 1215C DC/DC/Rly"),
    ("6ES7 215-1HG40-0XB0", "CPU 1215C DC/DC/Rly"),
    ("6ES7 216-1AL51-0XB0", "CPU 1216C DC/DC/DC"),
    ("6ES7 216-1ML50-0XB0", "CPU 1216"),
    ("6ES7 217-1AG40-0XB0", "CPU 1217C DC/DC/DC"),
    ("6ES7 217-1AM51-0XB0", "CPU 1217C DC/DC/DC"),
    ("6ES7 217-1MM50-0XB0", "CPU 1217"),
    ("6ES7 510-1DJ00-0AB0", "CPU 1510SP-1 PN"),
    ("6ES7 510-1DJ01-0AB0", "CPU 1510SP-1 PN"),
    ("6ES7 510-1DK03-0AB0", "CPU 1510SP-1 PN"),
    ("6ES7 510-1SJ00-0AB0", "CPU 1510SP F-1 PN"),
    ("6ES7 510-1SJ01-0AB0", "CPU 1510SP F-1 PN"),
    ("6ES7 510-1SK03-0AB0", "CPU 1510SP F-1 PN"),
    ("6ES7 511-1AK00-0AB0", "CPU 1511-1 PN"),
    ("6ES7 511-1AK01-0AB0", "CPU 1511-1 PN"),
    ("6ES7 511-1AK02-0AB0", "CPU 1511-1 PN"),
    ("6ES7 511-1AL03-0AB0", "CPU 1511-1 PN"),
    ("6ES7 511-1CK00-0AB0", "CPU 1511C-1 PN"),
    ("6ES7 511-1CK01-0AB0", "CPU 1511C-1 PN"),
    ("6ES7 511-1CL03-0AB0", "CPU 1511C-1 PN"),
    ("6ES7 511-1FK00-0AB0", "CPU 1511F-1 PN"),
    ("6ES7 511-1FK01-0AB0", "CPU 1511F-1 PN"),
    ("6ES7 511-1FK02-0AB0", "CPU 1511F-1 PN"),
    ("6ES7 511-1FL03-0AB0", "CPU 1511F-1 PN"),
    ("6ES7 511-1TK01-0AB0", "CPU 1511T-1 PN"),
    ("6ES7 511-1TL03-0AB0", "CPU 1511T-1 PN"),
    ("6ES7 511-1UK01-0AB0", "CPU 1511TF-1 PN"),
    ("6ES7 511-1UL03-0AB0", "CPU 1511TF-1 PN"),
    ("6ES7 512-1CK00-0AB0", "CPU 1512C-1 PN"),
    ("6ES7 512-1CK01-0AB0", "CPU 1512C-1 PN"),
    ("6ES7 512-1CM03-0AB0", "CPU 1512C-1 PN"),
    ("6ES7 512-1DK00-0AB0", "CPU 1512SP-1 PN"),
    ("6ES7 512-1DK01-0AB0", "CPU 1512SP-1 PN"),
    ("6ES7 512-1DM03-0AB0", "CPU 1512SP-1 PN"),
    ("6ES7 512-1SK00-0AB0", "CPU 1512SP F-1 PN"),
    ("6ES7 512-1SK01-0AB0", "CPU 1512SP F-1 PN"),
    ("6ES7 512-1SM03-0AB0", "CPU 1512SP F-1 PN"),
    ("6ES7 513-1AL00-0AB0", "CPU 1513-1 PN"),
    ("6ES7 513-1AL01-0AB0", "CPU 1513-1 PN"),
    ("6ES7 513-1AL02-0AB0", "CPU 1513-1 PN"),
    ("6ES7 513-1AM03-0AB0", "CPU 1513-1 PN"),
    ("6ES7 513-1FL00-0AB0", "CPU 1513F-1 PN"),
    ("6ES7 513-1FL01-0AB0", "CPU 1513F-1 PN"),
    ("6ES7 513-1FL02-0AB0", "CPU 1513F-1 PN"),
    ("6ES7 513-1FM03-0AB0", "CPU 1513F-1 PN"),
    ("6ES7 513-1RL00-0AB0", "CPU 1513R-1 PN"),
    ("6ES7 513-1RM03-0AB0", "CPU 1513R-1 PN"),
    ("6ES7 513-2GL00-0AB0", "CPU 1513pro F-2 PN"),
    ("6ES7 513-2GM03-0AB0", "CPU 1513pro F-2 PN"),
    ("6ES7 513-2PL00-0AB0", "CPU 1513pro-2 PN"),
    ("6ES7 513-2PM03-0AB0", "CPU 1513pro-2 PN"),
    ("6ES7 514-2DN03-0AB0", "CPU 1514SP-2 PN"),
    ("6ES7 514-2SN03-0AB0", "CPU 1514SP F-2 PN"),
    ("6ES7 514-2VN03-0AB0", "CPU 1514SP T-2 PN"),
    ("6ES7 514-2WN03-0AB0", "CPU 1514SP TF-2 PN"),
    ("6ES7 515-2AM00-0AB0", "CPU 1515-2 PN"),
    ("6ES7 515-2AM01-0AB0", "CPU 1515-2 PN"),
    ("6ES7 515-2AM02-0AB0", "CPU 1515-2 PN"),
    ("6ES7 515-2AN03-0AB0", "CPU 1515-2 PN"),
    ("6ES7 515-2FM00-0AB0", "CPU 1515F-2 PN"),
    ("6ES7 515-2FM01-0AB0", "CPU 1515F-2 PN"),
    ("6ES7 515-2FM02-0AB0", "CPU 1515F-2 PN"),
    ("6ES7 515-2FN03-0AB0", "CPU 1515F-2 PN"),
    ("6ES7 515-2RM00-0AB0", "CPU 1515R-2 PN"),
    ("6ES7 515-2RN03-0AB0", "CPU 1515R-2 PN"),
    ("6ES7 515-2TM01-0AB0", "CPU 1515T-2 PN"),
    ("6ES7 515-2TN03-0AB0", "CPU 1515T-2 PN"),
    ("6ES7 515-2UM01-0AB0", "CPU 1515TF-2 PN"),
    ("6ES7 515-2UN03-0AB0", "CPU 1515TF-2 PN"),
    ("6ES7 516-2GN00-0AB0", "CPU 1516pro F-2 PN"),
    ("6ES7 516-2GP03-0AB0", "CPU 1516pro F-2 PN"),
    ("6ES7 516-2PN00-0AB0", "CPU 1516pro-2 PN"),
    ("6ES7 516-2PP03-0AB0", "CPU 1516pro-2 PN"),
    ("6ES7 516-3AN00-0AB0", "CPU 1516-3 PN/DP"),
    ("6ES7 516-3AN01-0AB0", "CPU 1516-3 PN/DP"),
    ("6ES7 516-3AN02-0AB0", "CPU 1516-3 PN/DP"),
    ("6ES7 516-3AP03-0AB0", "CPU 1516-3 PN/DP"),
    ("6ES7 516-3FN00-0AB0", "CPU 1516F-3 PN/DP"),
    ("6ES7 516-3FN01-0AB0", "CPU 1516F-3 PN/DP"),
    ("6ES7 516-3FN02-0AB0", "CPU 1516F-3 PN/DP"),
    ("6ES7 516-3FP03-0AB0", "CPU 1516F-3 PN/DP"),
    ("6ES7 516-3TN00-0AB0", "CPU 1516T-3 PN/DP"),
    ("6ES7 516-3TP10-0AB0", "CPU 1516T-3 PN"),
    ("6ES7 516-3UN00-0AB0", "CPU 1516TF-3 PN/DP"),
    ("6ES7 516-3UP10-0AB0", "CPU 1516TF-3 PN"),
    ("6ES7 517-3AP00-0AB0", "CPU 1517-3 PN/DP"),
    ("6ES7 517-3AQ10-0AB0", "CPU 1517-3 PN"),
    ("6ES7 517-3FP00-0AB0", "CPU 1517F-3 PN/DP"),
    ("6ES7 517-3FP01-0AB0", "CPU 1517F-3 PN/DP"),
    ("6ES7 517-3FQ10-0AB0", "CPU 1517F-3 PN"),
    ("6ES7 517-3HP00-0AB0", "CPU 1517H-3 PN"),
    ("6ES7 517-3TP00-0AB0", "CPU 1517T-3 PN/DP"),
    ("6ES7 517-3TQ10-0AB0", "CPU 1517T-3 PN"),
    ("6ES7 517-3UP00-0AB0", "CPU 1517TF-3 PN/DP"),
    ("6ES7 517-3UQ10-0AB0", "CPU 1517TF-3 PN"),
    ("6ES7 517-4HQ10-0AB0", "CPU 1517H-4 PN"),
    ("6ES7 518-3AT10-0AB0", "CPU 1518-3 PN"),
    ("6ES7 518-3FT10-0AB0", "CPU 1518F-3 PN"),
    ("6ES7 518-3TT10-0AB0", "CPU 1518T-3 PN"),
    ("6ES7 518-3UT10-0AB0", "CPU 1518TF-3 PN"),
    ("6ES7 518-4AP00-0AB0", "CPU 1518-4 PN/DP"),
    ("6ES7 518-4AP00-3AB0", "CPU 1518-4 PN/DP"),
    ("6ES7 518-4AX00-1AB0", "CPU 1518-4 PN/DP MFP"),
    ("6ES7 518-4FP00-0AB0", "CPU 1518F-4 PN/DP"),
    ("6ES7 518-4FP00-3AB0", "CPU 1518F-4 PN/DP"),
    ("6ES7 518-4FX00-1AB0", "CPU 1518F-4 PN/DP MFP"),
    ("6ES7 518-4JP00-0AB0", "CPU 1518HF-4 PN"),
    ("6ES7 518-4JT10-0AB0", "CPU 1518HF-4 PN"),
    ("6ES7 518-4TP00-0AB0", "CPU 1518T-4 PN/DP"),
    ("6ES7 518-4UP00-0AB0", "CPU 1518TF-4 PN/DP"),
    ("6ES7 581-1AP00-0AB0", "CPU 1511V-1 PN"),
    ("6ES7 581-1FQ00-0AB0", "CPU 1511VF-1 PN"),
    ("6ES7 587-1AP00-0AB0", "CPU 1517V-1 PN"),
    ("6ES7 587-1FQ00-0AB0", "CPU 1517VF-1 PN"),
    ("6ES7 615-4DF10-0AB0", "CPU 1504D TF"),
    ("6ES7 615-4DF11-0AB0", "CPU 1504D TF"),
    ("6ES7 615-7DF10-0AB0", "CPU 1507D TF"),
    ("6ES7 615-7DF11-0AB0", "CPU 1507D TF"),
    ("6ES7 672-5AC00-0YA0", "CPU 1505S"),
    ("6ES7 672-5DC01-0YA0", "CPU 1505SP"),
    ("6ES7 672-5DC11-0YA0", "CPU 1505SP"),
    ("6ES7 672-5DC12-0YA0", "CPU 1505SP"),
    ("6ES7 672-5DC14-0YA0", "CPU 1505SP"),
    ("6ES7 672-5SC01-0YA0", "CPU 1505SP F"),
    ("6ES7 672-5SC11-0YA0", "CPU 1505SP F"),
    ("6ES7 672-5SC12-0YA0", "CPU 1505SP F"),
    ("6ES7 672-5SC14-0YA0", "CPU 1505SP F"),
    ("6ES7 672-5VC11-0YA0", "CPU 1505SP T"),
    ("6ES7 672-5VC12-0YA0", "CPU 1505SP T"),
    ("6ES7 672-5VC14-0YA0", "CPU 1505SP T"),
    ("6ES7 672-5WC11-0YA0", "CPU 1505SP TF"),
    ("6ES7 672-5WC12-0YA0", "CPU 1505SP TF"),
    ("6ES7 672-5WC14-0YA0", "CPU 1505SP TF"),
    ("6ES7 672-7AC00-0YA0", "CPU 1507S"),
    ("6ES7 672-7AC01-0YA0", "CPU 1507S"),
    ("6ES7 672-7AC02-0YA0", "CPU 1507S"),
    ("6ES7 672-7AC04-0YA0", "CPU 1507S"),
    ("6ES7 672-7FC01-0YA0", "CPU 1507S F"),
    ("6ES7 672-7FC02-0YA0", "CPU 1507S F"),
    ("6ES7 672-7FC04-0YA0", "CPU 1507S F"),
    ("6ES7 672-8AC01-0YA0", "CPU 1508S"),
    ("6ES7 672-8AC02-0YA0", "CPU 1508S"),
    ("6ES7 672-8AC04-0YA0", "CPU 1508S"),
    ("6ES7 672-8FC01-0YA0", "CPU 1508S F"),
    ("6ES7 672-8FC02-0YA0", "CPU 1508S F"),
    ("6ES7 672-8FC04-0YA0", "CPU 1508S F"),
    ("6ES7 672-8TC02-0YA0", "CPU 1508S T"),
    ("6ES7 672-8TC04-0YA0", "CPU 1508S T"),
    ("6ES7 672-8UC02-0YA0", "CPU 1508S TF"),
    ("6ES7 672-8UC04-0YA0", "CPU 1508S TF"),
    ("6ES7 677-2AA30-0AA0", "CPU 1515SP PC"),
    ("6ES7 677-2DBX2-0XB0", "CPU 1515SP PC"),
    ("6ES7 677-2DBX2-0XB1", "CPU 1515SP PC"),
    ("6ES7 677-2DBX3-0XB0", "CPU 1515SP PC"),
    ("6ES7 677-2DBX3-0XB1", "CPU 1515SP PC"),
    ("6ES7 677-2SBX2-0XB0", "CPU 1515SP PC F"),
    ("6ES7 677-2SBX2-0XB1", "CPU 1515SP PC F"),
    ("6ES7 677-2SBX3-0XB0", "CPU 1515SP PC F"),
    ("6ES7 677-2SBX3-0XB1", "CPU 1515SP PC F"),
    ("6ES7 677-2VBX2-0XB0", "CPU 1515SP PC"),
    ("6ES7 677-2VBX2-0XB1", "CPU 1515SP PC"),
    ("6ES7 677-2WBX2-0XB0", "CPU 1515SP PC F"),
    ("6ES7 677-2WBX2-0XB1", "CPU 1515SP PC F"),
    ("6ES7 841-0CC05-0YA5", "CPU 841 (PLCSIM)"),
    ("6ES7 SIM-01200-VPLC", "CPU-1200 Simulation"),
    ("6ES7 SIM-01500-VPLC", "CPU-1500 Simulation"),
    ("6ES7 SIM-ET200-VPLC", "CPU-ET200SP Simulation"),
];

/// What a PLC's ServerSessionVersion says about it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DeviceInfo {
    /// The PAOM string as sent, e.g. `1;6ES7 512-1SK01-0AB0;V1.8`.
    pub device_string: String,
    /// The article number, e.g. `6ES7 512-1SK01-0AB0`.
    pub order_number: String,
    /// The firmware version as sent, e.g. `V1.8`.
    pub firmware: String,
    /// The module name from [`DEVICE_NAMES`], `None` when unknown.
    pub name: Option<&'static str>,
    /// [`device_family`] of the order number.
    pub family: Option<&'static str>,
}

/// Splits a PAOM device string `<series>;<order number>;<firmware>` (fields may be
/// padded with spaces); `None` without three fields or an order number.
pub fn parse_device_string(device_string: &str) -> Option<DeviceInfo> {
    // Trimmed as Python's `str.strip` does, which also takes the separators 0x1C..0x1F.
    let fields: alloc::vec::Vec<&str> = device_string
        .split(';')
        .map(|f| f.trim_matches(|c: char| c.is_whitespace() || ('\x1c'..='\x1f').contains(&c)))
        .collect();
    if fields.len() < 3 || fields[1].is_empty() {
        return None;
    }
    let order_number = fields[1];
    Some(DeviceInfo {
        device_string: device_string.to_string(),
        order_number: order_number.to_string(),
        firmware: fields[fields.len() - 1].to_string(),
        name: device_name(order_number),
        family: device_family(order_number),
    })
}

/// The module name of an order number, or of the middle field of a PAOM string.
pub fn device_name(order_number: &str) -> Option<&'static str> {
    let mut key = order_number.trim();
    if key.contains(';') {
        let mut fields = key.split(';');
        fields.next();
        if let Some(field) = fields.next() {
            key = field.trim();
        }
    }
    DEVICE_NAMES
        .binary_search_by(|(k, _)| (*k).cmp(key))
        .ok()
        .map(|i| DEVICE_NAMES[i].1)
}

fn is_word(c: u8) -> bool {
    c.is_ascii_alphanumeric() || c == b'_'
}

/// `\b1\d{3}SP|\b15\d\dS\b`: an SP controller (`1512SP`) or a software one (`1505S`).
fn is_sp_or_software(name: &str) -> bool {
    let b = name.as_bytes();
    (0..b.len()).any(|i| {
        if i > 0 && is_word(b[i - 1]) {
            return false;
        }
        let digits = |from: usize, n: usize| {
            b.get(from..from + n)
                .is_some_and(|d| d.iter().all(u8::is_ascii_digit))
        };
        let sp = b[i] == b'1' && digits(i + 1, 3) && b.get(i + 4..i + 6) == Some(b"SP");
        let software = b.get(i..i + 2) == Some(b"15")
            && digits(i + 2, 2)
            && b.get(i + 4) == Some(&b'S')
            && !b.get(i + 5).is_some_and(|c| is_word(*c));
        sp || software
    })
}

/// The controller family of an order number: `s7-1200`, `s7-1500`, `s7-1500-sp` (SP
/// and software controllers), `plcsim` or `et200`; `None` when unknown.
pub fn device_family(order_number: &str) -> Option<&'static str> {
    let upper = device_name(order_number)?.to_ascii_uppercase();
    if upper.contains("ET200") {
        Some("et200")
    } else if upper.contains("SIM") {
        Some("plcsim")
    } else if is_sp_or_software(&upper) {
        Some("s7-1500-sp")
    } else if upper.contains("CPU 15") {
        Some("s7-1500")
    } else if upper.contains("CPU 12") {
        Some("s7-1200")
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn table_is_sorted_for_the_binary_search() {
        assert!(DEVICE_NAMES.windows(2).all(|w| w[0].0 < w[1].0));
    }

    #[test]
    fn fields_are_stripped_like_python_str_strip() {
        let info = parse_device_string("\x1c1;6ES7 515-2AM01-0AB0\x1f;V2.9 ").unwrap();
        assert_eq!(info.order_number, "6ES7 515-2AM01-0AB0");
        assert_eq!(info.firmware, "V2.9");
    }
}
