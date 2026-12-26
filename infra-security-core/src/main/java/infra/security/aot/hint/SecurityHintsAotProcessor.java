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

package infra.security.aot.hint;

import infra.aot.generate.GenerationContext;
import infra.beans.factory.aot.BeanFactoryInitializationAotContribution;
import infra.beans.factory.aot.BeanFactoryInitializationAotProcessor;
import infra.beans.factory.aot.BeanFactoryInitializationCode;
import infra.beans.factory.config.ConfigurableBeanFactory;

final class SecurityHintsAotProcessor implements BeanFactoryInitializationAotProcessor {

  @Override
  public BeanFactoryInitializationAotContribution processAheadOfTime(ConfigurableBeanFactory beanFactory) {
    return new AuthorizationProxyFactoryAotContribution(beanFactory);
  }

  private static final class AuthorizationProxyFactoryAotContribution
          implements BeanFactoryInitializationAotContribution {

    private final ConfigurableBeanFactory beanFactory;

    private AuthorizationProxyFactoryAotContribution(ConfigurableBeanFactory beanFactory) {
      this.beanFactory = beanFactory;
    }

    @Override
    public void applyTo(GenerationContext context, BeanFactoryInitializationCode code) {
      this.beanFactory.getBeanProvider(SecurityHintsRegistrar.class)
              .forEach((provider) -> provider.registerHints(context.getRuntimeHints(), this.beanFactory));
    }

  }

}
