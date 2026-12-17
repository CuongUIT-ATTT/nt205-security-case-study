# Offline sample pack

These files contain synthetic data only. The [original lab evidence](../README.md) is separate.

| Input | Exercise | Expected outcome |
| --- | --- | --- |
| [Role changes](roles.csv) | Compare approval and outcome for each administrator grant. | Only E03 triggers R1. |
| [Sign-ins](signins.csv) | Compare privilege, origin and outcome for each sign-in. | Only E08 triggers R2. |
| [Control run](controls.csv) | Repeat both checks with E03 approved and E08 moved to the approved station. All other fields stay unchanged. | Neither rule fires. |

Use the [rule definitions](../POC.md) and record your decisions in a copy of the [blank worksheet](worksheet.csv). Compare with the [answer key](expected.csv) and the [two original synthetic alerts](../alerts.csv). The control run tests rule behavior only. It says nothing about whether the lab was remediated.
