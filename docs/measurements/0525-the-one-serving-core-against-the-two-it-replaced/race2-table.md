| run | tree | load 1-min start-end (a core) | bare req/s | bare CPU s/100k | bare req/CPU s | reactor req/s | reactor CPU s/100k | reactor req/CPU s | against the bare loop | exit |
| 1.1 | base | 43.2-112.2 (0.67-1.75) | 271346 | 1.4441 | 69246 | 232287 | 1.5303 | 65345 | -5.63 % | 101 |
| 1.2 | final2 | 112.2-118.3 (1.75-1.85) | 255981 | 1.4454 | 69184 | 245293 | 1.4976 | 66772 | -3.49 % | 101 |
| 1.3 | final2 | 118.3-60.2 (1.85-0.94) | 273415 | 1.4197 | 70437 | 254043 | 1.5074 | 66341 | -5.82 % | 101 |
| 1.4 | base | 60.2-73.0 (0.94-1.14) | 260481 | 1.4535 | 68798 | 263394 | 1.4937 | 66948 | -2.69 % | 0 |
| 1.5 | base | 73.0-58.9 (1.14-0.92) | 258550 | 1.4714 | 67962 | 264366 | 1.5004 | 66647 | -1.93 % | 0 |
| 1.6 | final2 | 58.9-43.2 (0.92-0.67) | 275025 | 1.4485 | 69037 | 263314 | 1.5143 | 66037 | -4.35 % | 101 |
| 1.7 | final2 | 43.2-61.4 (0.67-0.96) | 232286 | 1.4690 | 68072 | 262154 | 1.5187 | 65844 | -3.27 % | 101 |
| 1.8 | base | 61.4-32.3 (0.96-0.50) | 271808 | 1.4642 | 68298 | 261523 | 1.5150 | 66006 | -3.36 % | 101 |
| 2.1 | base | 45.2-94.2 (0.71-1.47) | 268355 | 1.4379 | 69548 | 253459 | 1.4956 | 66863 | -3.86 % | 101 |
| 2.2 | final2 | 94.2-81.4 (1.47-1.27) | 270528 | 1.4287 | 69992 | 244744 | 1.5283 | 65433 | -6.51 % | 101 |
| 2.3 | final2 | 81.4-95.7 (1.27-1.50) | 266359 | 1.4670 | 68167 | 251335 | 1.5610 | 64061 | -6.02 % | 101 |
| 2.4 | base | 95.7-89.0 (1.50-1.39) | 264454 | 1.4356 | 69656 | 257064 | 1.5502 | 64507 | -7.39 % | 101 |
| 2.5 | base | 89.0-72.6 (1.39-1.13) | 256043 | 1.4702 | 68019 | 252355 | 1.5462 | 64673 | -4.92 % | 101 |
| 2.6 | final2 | 72.6-58.3 (1.13-0.91) | 273519 | 1.4426 | 69320 | 257535 | 1.5351 | 65140 | -6.03 % | 101 |

| tree | runs | reactor req/s | reactor CPU s/100k | reactor req/CPU s | bare req/s | bare CPU s/100k | bare req/CPU s | against the bare loop |
| base | 7 | 257,064 (232,287 to 264,366) | 1.5150 (1.4937 to 1.5502) | 66,006 (64,507 to 66,948) | 264,454 (256,043 to 271,808) | 1.4535 (1.4356 to 1.4714) | 68,798 (67,962 to 69,656) | -3.86 % (-7.39 % to -1.93 %) |
| final2 | 7 | 254,043 (244,744 to 263,314) | 1.5187 (1.4976 to 1.5610) | 65,844 (64,061 to 66,772) | 270,528 (232,286 to 275,025) | 1.4454 (1.4197 to 1.4690) | 69,184 (68,072 to 70,437) | -5.82 % (-6.51 % to -3.27 %) |

final2's median of reactor req/s 254043 inside base's range [232287, 264366]: True
base's median of reactor req/s 257064 inside final2's range [244744, 263314]: True
final2's median of reactor CPU 1.5187 inside base's range [1.4937, 1.5502]: True
base's median of reactor CPU 1.515 inside final2's range [1.4976, 1.561]: True
final2's median of reactor req/CPU 65844 inside base's range [64507, 66948]: True
base's median of reactor req/CPU 66006 inside final2's range [64061, 66772]: True
final2's median of bare req/s 270528 inside base's range [256043, 271808]: True
base's median of bare req/s 264454 inside final2's range [232286, 275025]: True
final2's median of bare CPU 1.4454 inside base's range [1.4356, 1.4714]: True
base's median of bare CPU 1.4535 inside final2's range [1.4197, 1.469]: True
final2's median of bare req/CPU 69184 inside base's range [67962, 69656]: True
base's median of bare req/CPU 68798 inside final2's range [68072, 70437]: True
final2's median of against -5.82 inside base's range [-7.39, -1.93]: True
base's median of against -3.86 inside final2's range [-6.51, -3.27]: True
