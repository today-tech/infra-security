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
import org.aopalliance.intercept.MethodInvocation;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.extension.ExtendWith;

import infra.beans.factory.annotation.Autowired;
import infra.beans.factory.support.BeanDefinitionBuilder;
import infra.context.BootstrapContext;
import infra.context.annotation.AdviceMode;
import infra.context.annotation.Configuration;
import infra.context.annotation.Import;
import infra.context.annotation.ImportBeanDefinitionRegistrar;
import infra.core.type.AnnotationMetadata;
import infra.security.access.AccessDeniedException;
import infra.security.config.test.InfraTestContext;
import infra.security.config.test.InfraTestContextExtension;
import infra.security.test.context.annotation.SecurityTestExecutionListeners;
import infra.security.test.context.support.WithMockUser;
import infra.test.context.junit.jupiter.InfraExtension;

import static org.assertj.core.api.Assertions.assertThat;
import static org.assertj.core.api.Assertions.assertThatExceptionOfType;

/**
 * @author Rob Winch
 * @author Josh Cummings
 */
@ExtendWith({ InfraExtension.class, InfraTestContextExtension.class })
@SecurityTestExecutionListeners
public class NamespaceGlobalMethodSecurityTests {

  public final InfraTestContext spring = new InfraTestContext(this);

  @Autowired(required = false)
  private MethodSecurityService service;

  @Test
  @WithMockUser
  public void methodSecurityWhenCustomAfterInvocationManagerThenAuthorizes() {
    this.spring.register(CustomAfterInvocationManagerConfig.class, MethodSecurityServiceConfig.class).autowire();
    assertThatExceptionOfType(AccessDeniedException.class).isThrownBy(() -> this.service.preAuthorizePermitAll());
  }

  @Test
  @WithMockUser
  public void methodSecurityWhenCustomAuthenticationManagerThenAuthorizes() {
    this.spring.register(CustomAuthenticationConfig.class, MethodSecurityServiceConfig.class).autowire();
    assertThatExceptionOfType(UnsupportedOperationException.class).isThrownBy(() -> this.service.preAuthorize());
  }

  @Test
  @WithMockUser
  public void methodSecurityWhenJsr250EnabledThenAuthorizes() {
    this.spring.register(Jsr250Config.class, MethodSecurityServiceConfig.class).autowire();
    this.service.preAuthorize();
    this.service.secured();
    this.service.jsr250PermitAll();
    assertThatExceptionOfType(AccessDeniedException.class).isThrownBy(() -> this.service.jsr250());
  }

  @Test
  @WithMockUser
  public void methodSecurityWhenCustomMethodSecurityMetadataSourceThenAuthorizes() {
    this.spring.register(CustomMethodSecurityMetadataSourceConfig.class, MethodSecurityServiceConfig.class)
            .autowire();
    assertThatExceptionOfType(AccessDeniedException.class).isThrownBy(() -> this.service.preAuthorize());
    assertThatExceptionOfType(AccessDeniedException.class).isThrownBy(() -> this.service.secured());
    assertThatExceptionOfType(AccessDeniedException.class).isThrownBy(() -> this.service.jsr250());
  }

  @Test
  @WithMockUser
  public void methodSecurityWhenPrePostEnabledThenPreAuthorizes() {
    this.spring.register(PreAuthorizeConfig.class, MethodSecurityServiceConfig.class).autowire();
    this.service.secured();
    this.service.jsr250();
    assertThatExceptionOfType(AccessDeniedException.class).isThrownBy(() -> this.service.preAuthorize());
  }

  @Test
  @WithMockUser
  public void methodSecurityWhenPrePostEnabledAndCustomGlobalMethodSecurityConfigurationThenPreAuthorizes() {
    this.spring.register(PreAuthorizeExtendsGMSCConfig.class, MethodSecurityServiceConfig.class).autowire();
    this.service.secured();
    this.service.jsr250();
    assertThatExceptionOfType(AccessDeniedException.class).isThrownBy(() -> this.service.preAuthorize());
  }

  @Test
  @WithMockUser
  public void methodSecurityWhenProxyTargetClassThenDoesNotWireToInterface() {
    this.spring.register(ProxyTargetClassConfig.class, MethodSecurityServiceConfig.class).autowire();
    // make sure service was actually proxied
    assertThat(this.service.getClass().getInterfaces()).doesNotContain(MethodSecurityService.class);
    assertThatExceptionOfType(AccessDeniedException.class).isThrownBy(() -> this.service.preAuthorize());
  }

  @Test
  @WithMockUser
  public void methodSecurityWhenDefaultProxyThenWiresToInterface() {
    this.spring.register(DefaultProxyConfig.class, MethodSecurityServiceConfig.class).autowire();
    assertThat(this.service.getClass().getInterfaces()).contains(MethodSecurityService.class);
    assertThatExceptionOfType(AccessDeniedException.class).isThrownBy(() -> this.service.preAuthorize());
  }

  @Test
  @WithMockUser
  public void methodSecurityWhenCustomRunAsManagerThenRunAsWrapsAuthentication() {
    this.spring.register(CustomRunAsManagerConfig.class, MethodSecurityServiceConfig.class).autowire();
    assertThat(this.service.runAs().getAuthorities())
            .anyMatch((authority) -> "ROLE_RUN_AS_SUPER".equals(authority.getAuthority()));
  }

  @Test
  @WithMockUser
  public void methodSecurityWhenSecuredEnabledThenSecures() {
    this.spring.register(SecuredConfig.class, MethodSecurityServiceConfig.class).autowire();
    assertThatExceptionOfType(AccessDeniedException.class).isThrownBy(() -> this.service.secured());
    this.service.securedUser();
    this.service.preAuthorize();
    this.service.jsr250();
  }

  @Test
  @WithMockUser
  public void methodSecurityWhenMissingEnableAnnotationThenShowsHelpfulError() {
    assertThatExceptionOfType(Exception.class)
            .isThrownBy(() -> this.spring.register(ExtendsNoEnableAnntotationConfig.class).autowire())
            .withStackTraceContaining(EnableMethodSecurity.class.getName() + " is required");
  }

  @Test
  @WithMockUser
  public void methodSecurityWhenImportingGlobalMethodSecurityConfigurationSubclassThenAuthorizes() {
    this.spring.register(ImportSubclassGMSCConfig.class, MethodSecurityServiceConfig.class).autowire();
    this.service.secured();
    this.service.jsr250();
    assertThatExceptionOfType(AccessDeniedException.class).isThrownBy(() -> this.service.preAuthorize());
  }

  @Configuration
  @EnableMethodSecurity(prePostEnabled = true)
  public static class CustomAfterInvocationManagerConfig {

  }

  @Configuration
  @EnableMethodSecurity(prePostEnabled = true)
  public static class CustomAuthenticationConfig {

  }

  @Configuration
  @EnableMethodSecurity(jsr250Enabled = true)
  public static class Jsr250Config {

  }

  @Configuration
  @EnableMethodSecurity
  public static class CustomMethodSecurityMetadataSourceConfig {

  }

  @Configuration
  @EnableMethodSecurity(mode = AdviceMode.ASPECTJ, securedEnabled = true)
  public static class AspectJModeConfig {

  }

  @Configuration
  @EnableMethodSecurity(mode = AdviceMode.ASPECTJ, securedEnabled = true)
  public static class AspectJModeExtendsGMSCConfig {

  }

  private static class AdvisorOrderConfig implements ImportBeanDefinitionRegistrar {

    @Override
    public void registerBeanDefinitions(AnnotationMetadata importMetadata, BootstrapContext context) {
      BeanDefinitionBuilder advice = BeanDefinitionBuilder.rootBeanDefinition(ExceptingInterceptor.class);
      context.registerBeanDefinition("exceptingInterceptor", advice.getBeanDefinition());
    }

    private static class ExceptingInterceptor implements MethodInterceptor {

      @Override
      public Object invoke(MethodInvocation invocation) {
        throw new UnsupportedOperationException("Deny All");
      }

    }

  }

  @Configuration
  @EnableMethodSecurity(jsr250Enabled = true)
  @Import(AdvisorOrderConfig.class)
  public static class DefaultOrderConfig {

  }

  @Configuration
  @EnableMethodSecurity(prePostEnabled = true)
  public static class PreAuthorizeConfig {

  }

  @Configuration
  @EnableMethodSecurity(prePostEnabled = true)
  public static class PreAuthorizeExtendsGMSCConfig {

  }

  @Configuration
  @EnableMethodSecurity(proxyTargetClass = true, prePostEnabled = true)
  public static class ProxyTargetClassConfig {

  }

  @Configuration
  @EnableMethodSecurity(prePostEnabled = true)
  public static class DefaultProxyConfig {

  }

  @Configuration
  @EnableMethodSecurity(securedEnabled = true)
  public static class CustomRunAsManagerConfig {

  }

  @Configuration
  @EnableMethodSecurity(securedEnabled = true)
  public static class SecuredConfig {

  }

  @Configuration
  public static class ExtendsNoEnableAnntotationConfig {

  }

  @Configuration
  @Import(PreAuthorizeExtendsGMSCConfig.class)
  public static class ImportSubclassGMSCConfig {

  }

}
