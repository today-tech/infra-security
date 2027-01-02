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

// Modifications Copyright 2026 - 2027 the TODAY authors.

package infra.security.config.annotation.authentication.configuration;

import org.jspecify.annotations.Nullable;

import java.util.Set;

import infra.aop.framework.AopProxyUtils;
import infra.aot.generate.GenerationContext;
import infra.aot.hint.ProxyHints;
import infra.beans.factory.aot.BeanRegistrationAotContribution;
import infra.beans.factory.aot.BeanRegistrationAotProcessor;
import infra.beans.factory.aot.BeanRegistrationCode;
import infra.beans.factory.support.RegisteredBean;
import infra.security.authentication.AuthenticationManager;
import infra.util.ClassUtils;

/**
 * AOT {@code BeanRegistrationAotProcessor} that detects beans that implement
 * {@link AuthenticationManager} creates the required proxy hints.
 *
 * @author Marcus da Coregio
 * @see AuthenticationConfiguration#getAuthenticationManager()
 */
class AuthenticationManagerBeanRegistrationAotProcessor implements BeanRegistrationAotProcessor {

  @Override
  public @Nullable BeanRegistrationAotContribution processAheadOfTime(RegisteredBean registeredBean) {
    Class<?> beanClass = registeredBean.getBeanClass();
    Set<Class<?>> allInterfacesForClass = ClassUtils.getAllInterfacesForClassAsSet(beanClass);
    if (allInterfacesForClass.contains(AuthenticationManager.class)) {
      return new AuthenticationManagerBeanRegistrationAotContribution();
    }
    return null;
  }

  private static final class AuthenticationManagerBeanRegistrationAotContribution
          implements BeanRegistrationAotContribution {

    @Override
    public void applyTo(GenerationContext generationContext, BeanRegistrationCode beanRegistrationCode) {
      ProxyHints proxyHints = generationContext.getRuntimeHints().proxies();
      proxyHints.registerJdkProxy(AopProxyUtils.completeJdkProxyInterfaces(AuthenticationManager.class));
    }

  }

}
