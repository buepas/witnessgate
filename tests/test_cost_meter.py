import unittest

from angrllm.config import CostMeter


class CostMeterTests(unittest.TestCase):
    def test_glm_5_2_pricing_is_not_zero(self):
        meter = CostMeter(model="glm-5.2")
        meter.add_usage({"input_tokens": 10_000, "output_tokens": 13_000})
        # GLM-5.2 official pricing is $1.40/M input and $4.40/M output:
        # 10k * 1.40 / 1M + 13k * 4.40 / 1M = 0.0712
        self.assertEqual(meter.summary()["usd"], 0.0712)

    def test_glm_pricing_is_case_insensitive(self):
        meter = CostMeter(model="GLM-5.2")
        meter.add_usage({"input_tokens": 1_000, "output_tokens": 1_000})
        self.assertEqual(meter.summary()["usd"], 0.0058)


if __name__ == "__main__":
    unittest.main()
