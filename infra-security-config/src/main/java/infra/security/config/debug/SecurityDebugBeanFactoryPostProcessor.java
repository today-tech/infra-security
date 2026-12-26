/*
 * Copyright 2004-present the original author or authors.
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *      https://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

package infra.security.config.debug;

import infra.logging.Logger;
import infra.logging.LoggerFactory;

import infra.beans.BeansException;
import infra.beans.factory.config.BeanDefinition;
import infra.beans.factory.config.ConfigurableBeanFactory;
import infra.beans.factory.support.BeanDefinitionBuilder;
import infra.beans.factory.support.BeanDefinitionRegistry;
import infra.beans.factory.support.BeanDefinitionRegistryPostProcessor;

import infra.security.config.BeanIds;
import infra.security.web.debug.DebugFilter;

/**
 * @author Luke Taylor
 * @author Rob Winch
 */
public class SecurityDebugBeanFactoryPostProcessor implements BeanDefinitionRegistryPostProcessor {

  private final Logger logger = LoggerFactory.getLogger(getClass());

  @Override
  public void postProcessBeanDefinitionRegistry(BeanDefinitionRegistry registry) throws BeansException {
    this.logger.warn("""
            
            ********************************************************************
            **********        Security debugging is enabled.       *************
            **********    This may include sensitive information.  *************
            **********      Do not use in a production system!     *************
            ********************************************************************
            
            """);
    // INFRA_SECURITY_FILTER_CHAIN does not exist yet since it is an alias that has
    // not been processed, so use FILTER_CHAIN_PROXY
    if (registry.containsBeanDefinition(BeanIds.FILTER_CHAIN_PROXY)) {
      BeanDefinition fcpBeanDef = registry.getBeanDefinition(BeanIds.FILTER_CHAIN_PROXY);
      BeanDefinitionBuilder debugFilterBldr = BeanDefinitionBuilder.genericBeanDefinition(DebugFilter.class);
      debugFilterBldr.addConstructorArgValue(fcpBeanDef);
      // Remove the alias to INFRA_SECURITY_FILTER_CHAIN, so that it does not
      // override the new
      // INFRA_SECURITY_FILTER_CHAIN definition
      registry.removeAlias(BeanIds.INFRA_SECURITY_FILTER_CHAIN);
      registry.registerBeanDefinition(BeanIds.INFRA_SECURITY_FILTER_CHAIN, debugFilterBldr.getBeanDefinition());
    }
  }

  @Override
  public void postProcessBeanFactory(ConfigurableBeanFactory beanFactory) throws BeansException {
  }

}
