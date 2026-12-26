package core;


import infra.logging.Logger;
import infra.logging.LoggerFactory;


public class HasOptional {

	public static void doStuffWithOptionalDependency() {
		Logger logger = LoggerFactory.getLogger(HasOptional.class);
		logger.debug("This is optional");
	}
}
