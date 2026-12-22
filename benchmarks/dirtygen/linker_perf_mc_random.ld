/* Link before the MC script so its .bss wildcard does not absorb these lines.
   Keep HS control data off the workers' page-ID sets (16..63). */
SECTIONS
{
  .mc_random_state 0x800082c0 (NOLOAD) :
  {
    *(.bss.hart_state)
    *(.bss.epoch_sync)
  }
}
INSERT AFTER .perf_mc_selection;
