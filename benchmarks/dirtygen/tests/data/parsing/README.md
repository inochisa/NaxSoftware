# 固定合成UART fixture

measurement.txt是已有measurement单hartREPEAT/8测试输入的固定序列化快照，不是实测结果。原fixture的字段值来自test_wp_single_oracle、test_wp_epoch_timing和test_wp_measurement；这里只在迁移时展开一次，测试运行时不再调用这些构造器或从生产schema补字段。

expected.json单独给出已知结果：workload=10；discover=3、normalize=4、harvest=7；rearm=5、HFENCE=6、reset=7、resume=8、quiesce=2，因此pause=35、epoch=45。canonical为页0；每sample一次WP fault。它不由被测parser生成。
