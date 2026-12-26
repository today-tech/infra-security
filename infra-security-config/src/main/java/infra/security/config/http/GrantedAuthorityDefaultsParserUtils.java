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

package infra.security.config.http;

import infra.beans.BeansException;
import infra.beans.factory.support.RootBeanDefinition;
import infra.beans.factory.xml.ParserContext;
import infra.context.ApplicationContext;
import infra.context.ApplicationContextAware;

import infra.security.config.core.GrantedAuthorityDefaults;

/**
 * @author Rob Winch
 * @author Ngoc Nhan
 */
final class GrantedAuthorityDefaultsParserUtils {

  private GrantedAuthorityDefaultsParserUtils() {
  }

  static RootBeanDefinition registerWithDefaultRolePrefix(ParserContext pc,
          Class<? extends AbstractGrantedAuthorityDefaultsBeanFactory> beanFactoryClass) {
    RootBeanDefinition beanFactoryDefinition = new RootBeanDefinition(beanFactoryClass);
    String beanFactoryRef = pc.getReaderContext().generateBeanName(beanFactoryDefinition);
    pc.getRegistry().registerBeanDefinition(beanFactoryRef, beanFactoryDefinition);
    RootBeanDefinition bean = new RootBeanDefinition();
    bean.setFactoryBeanName(beanFactoryRef);
    bean.setFactoryMethodName("getBean");
    return bean;
  }

  abstract static class AbstractGrantedAuthorityDefaultsBeanFactory implements ApplicationContextAware {

    protected String rolePrefix = "ROLE_";

    @Override
    public final void setApplicationContext(ApplicationContext applicationContext) throws BeansException {
      applicationContext.getBeanProvider(GrantedAuthorityDefaults.class)
              .ifUnique((grantedAuthorityDefaults) -> this.rolePrefix = grantedAuthorityDefaults.getRolePrefix());
    }

    abstract Object getBean();

  }

}
