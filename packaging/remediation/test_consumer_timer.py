import configparser
from pathlib import Path


def test_consumer_timer_keeps_the_polling_window():
    unit = Path(__file__).with_name("constellation-remediation-consumer.timer")
    config = configparser.ConfigParser()
    config.read_string(unit.read_text())
    timer = config["Timer"]
    assert timer["OnBootSec"] == "60s"
    assert timer["OnUnitInactiveSec"] == "10s"
    assert timer["AccuracySec"] == "1s"
    assert timer["Unit"] == "constellation-remediation-consumer.service"
