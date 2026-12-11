"""Stage an isolated recovery-only source delta against the sealed BOSA driver."""

from pathlib import Path
import sys


source = Path(sys.argv[1])
driver = source.read_text(encoding="utf-8")
anchor = "static int bosa_probe_tx_check(struct i2c_client *client, const char *phase)"
call_site = '\tret = bosa_probe_tx_check(client, "before DDM");'
if driver.count(anchor) != 1 or driver.count(call_site) != 1:
    raise RuntimeError("Unexpected sealed BOSA implementation")

recovery = r'''/* Recovery-only: restore the volatile soft-disable bit with NNI TX in reset. */
static int bosa_recovery_soft_disable(struct hsan_bosa *bosa)
{
	struct i2c_client *client = bosa->a2;
	u8 command[] = { BOSA_STATUS, BOSA_SOFT_DISABLED };
	u8 status, monitor[4];
	int ret;

	if (!bosa->nni || (readl(bosa->nni + PON_NNI_RESET) & PON_RESET_SDS_TX))
		return -EIO;
	ret = hsan_bosa_guard(&client->dev, false);
	if (ret)
		return ret;
	ret = bosa_read_status(client);
	if (ret < 0)
		return ret;
	status = ret;
	ret = bosa_read(client, BOSA_TX_MONITOR_START, monitor, sizeof(monitor));
	if (ret)
		return ret;
	dev_info(&client->dev, "recovery initial A2 0x6e=0x%02x TX monitor=%*phN\n",
		 status, (int)sizeof(monitor), monitor);
	if (get_unaligned_be32(monitor))
		return -EIO;
	if (status == BOSA_SOFT_DISABLED)
		return 0;
	if (status != 0)
		return -EIO;

	/* Only the known 0x00 state may be changed, and only to disabled. */
	ret = i2c_master_send(client, command, sizeof(command));
	if (ret != sizeof(command))
		return ret < 0 ? ret : -EIO;
	msleep(100);
	ret = bosa_check_tx_gates(client, &status);
	if (ret || status != BOSA_SOFT_DISABLED)
		return ret ?: -EIO;
	dev_info(&client->dev, "recovery asserted A2 0x6e=0x40 with TX monitor zero\n");
	return 0;
}

'''
call = ('\tret = bosa_recovery_soft_disable(bosa);\n'
        '\tif (ret)\n'
        '\t\treturn dev_err_probe(dev, ret, "PON disable recovery aborted\\n");\n')
source.write_text(driver.replace(anchor, recovery + anchor).replace(call_site, call + call_site),
                  encoding="utf-8", newline="\n")
