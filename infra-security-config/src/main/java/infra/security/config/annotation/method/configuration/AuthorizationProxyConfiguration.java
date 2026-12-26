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

package infra.security.config.annotation.method.configuration;

import org.aopalliance.intercept.MethodInterceptor;
import infra.aop.AopInfrastructureBean;
import infra.beans.factory.ObjectProvider;
import infra.beans.factory.config.BeanDefinition;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.context.annotation.Role;

import java.util.ArrayList;
import java.util.List;

import infra.security.authorization.AuthorizationProxyFactory;
import infra.security.authorization.method.AuthorizationAdvisor;
import infra.security.authorization.method.AuthorizationAdvisorProxyFactory;
import infra.security.authorization.method.AuthorizationAdvisorProxyFactory.TargetVisitor;
import infra.security.authorization.method.AuthorizeReturnObjectMethodInterceptor;
import infra.security.config.Customizer;
import infra.security.aot.hint.AuthorizeReturnObjectCoreHintsRegistrar;
import infra.security.aot.hint.SecurityHintsRegistrar;

@Configuration(proxyBeanMethods = false)
final class AuthorizationProxyConfiguration implements AopInfrastructureBean {

  @Bean
  @Role(BeanDefinition.ROLE_INFRASTRUCTURE)
  static AuthorizationAdvisorProxyFactory authorizationProxyFactory(
          ObjectProvider<AuthorizationAdvisor> authorizationAdvisors, ObjectProvider<TargetVisitor> targetVisitors,
          ObjectProvider<Customizer<AuthorizationAdvisorProxyFactory>> customizers) {
    List<AuthorizationAdvisor> advisors = new ArrayList<>();
    authorizationAdvisors.forEach(advisors::add);
    List<TargetVisitor> visitors = new ArrayList<>();
    targetVisitors.orderedStream().forEach(visitors::add);
    visitors.add(TargetVisitor.defaults());
    AuthorizationAdvisorProxyFactory factory = new AuthorizationAdvisorProxyFactory(advisors);
    factory.setTargetVisitor(TargetVisitor.of(visitors.toArray(TargetVisitor[]::new)));
    customizers.forEach((c) -> c.customize(factory));
    return factory;
  }

  @Bean
  @Role(BeanDefinition.ROLE_INFRASTRUCTURE)
  static MethodInterceptor authorizeReturnObjectMethodInterceptor() {
    return new AuthorizeReturnObjectMethodInterceptor();
  }

  @Bean
  @Role(BeanDefinition.ROLE_INFRASTRUCTURE)
  static SecurityHintsRegistrar authorizeReturnObjectHintsRegistrar(AuthorizationProxyFactory proxyFactory) {
    return new AuthorizeReturnObjectCoreHintsRegistrar(proxyFactory);
  }

}
