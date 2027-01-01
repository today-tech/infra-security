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

package infra.security.config.annotation.web.configuration;

import org.jspecify.annotations.Nullable;

import java.util.Collections;
import java.util.List;

import infra.beans.factory.ObjectProvider;
import infra.beans.factory.annotation.Autowired;
import infra.beans.factory.config.ConfigurableBeanFactory;
import infra.context.annotation.Bean;
import infra.context.annotation.Configuration;
import infra.context.annotation.DependsOn;
import infra.context.annotation.ImportAware;
import infra.core.OrderComparator;
import infra.core.Ordered;
import infra.core.annotation.AnnotationUtils;
import infra.core.annotation.MergedAnnotation;
import infra.core.annotation.Order;
import infra.core.type.AnnotationMetadata;
import infra.security.access.expression.SecurityExpressionHandler;
import infra.security.config.Customizer;
import infra.security.config.ObjectPostProcessor;
import infra.security.config.annotation.SecurityConfigurer;
import infra.security.config.annotation.web.WebSecurityConfigurer;
import infra.security.config.annotation.web.builders.HttpSecurity;
import infra.security.config.annotation.web.builders.WebSecurity;
import infra.security.config.crypto.RsaKeyConversionServicePostProcessor;
import infra.security.context.DelegatingApplicationListener;
import infra.security.web.FilterChainProxy;
import infra.security.web.FilterInvocation;
import infra.security.web.SecurityFilterChain;
import infra.security.web.access.WebInvocationPrivilegeEvaluator;
import infra.web.Filter;

/**
 * Uses a {@link WebSecurity} to create the {@link FilterChainProxy} that performs the web
 * based security for INFRA Security. It then exports the necessary beans. Customizations
 * can be made to {@link WebSecurity} by implementing {@link WebSecurityConfigurer} and
 * exposing it as a {@link Configuration} or exposing a {@link WebSecurityCustomizer}
 * bean. This configuration is imported when using {@link EnableWebSecurity}.
 *
 * @author Rob Winch
 * @author Keesun Baik
 * @author Yanming Zhou
 * @see EnableWebSecurity
 * @see WebSecurity
 */
@Configuration(proxyBeanMethods = false)
public class WebSecurityConfiguration implements ImportAware {

  public static final String DEFAULT_FILTER_NAME = "infraSecurityFilterChain";

  private @Nullable WebSecurity webSecurity;

  private @Nullable Boolean debugEnabled;

  private List<SecurityFilterChain> securityFilterChains = Collections.emptyList();

  private List<WebSecurityCustomizer> webSecurityCustomizers = Collections.emptyList();

  @Bean
  public static DelegatingApplicationListener delegatingApplicationListener() {
    return new DelegatingApplicationListener();
  }

  @Bean
  @DependsOn(DEFAULT_FILTER_NAME)
  public SecurityExpressionHandler<FilterInvocation> webSecurityExpressionHandler() {
    return this.webSecurity.getExpressionHandler();
  }

  /**
   * Creates the INFRA Security Filter Chain
   *
   * @return the {@link Filter} that represents the security filter chain
   */
  @Bean(name = DEFAULT_FILTER_NAME)
  public Filter infraSecurityFilterChain(ObjectProvider<HttpSecurity> provider) throws Exception {
    boolean hasFilterChain = !this.securityFilterChains.isEmpty();
    if (!hasFilterChain) {
      this.webSecurity.addSecurityFilterChainBuilder(() -> {
        HttpSecurity httpSecurity = provider.get();
        httpSecurity.authorizeHttpRequests((authorize) -> authorize.anyRequest().authenticated());
        httpSecurity.formLogin(Customizer.withDefaults());
        httpSecurity.httpBasic(Customizer.withDefaults());
        return httpSecurity.build();
      });
    }
    for (SecurityFilterChain securityFilterChain : this.securityFilterChains) {
      this.webSecurity.addSecurityFilterChainBuilder(() -> securityFilterChain);
    }
    for (WebSecurityCustomizer customizer : this.webSecurityCustomizers) {
      customizer.customize(this.webSecurity);
    }
    return this.webSecurity.build();
  }

  /**
   * Creates the {@link WebInvocationPrivilegeEvaluator} that is necessary to evaluate
   * privileges for a given web URI
   *
   * @return the {@link WebInvocationPrivilegeEvaluator}
   */
  @Bean
  @DependsOn(DEFAULT_FILTER_NAME)
  public WebInvocationPrivilegeEvaluator privilegeEvaluator() {
    return this.webSecurity.getPrivilegeEvaluator();
  }

  /**
   * Sets the {@code <SecurityConfigurer<FilterChainProxy, WebSecurityBuilder>}
   * instances used to create the web configuration.
   *
   * @param objectPostProcessor the {@link ObjectPostProcessor} used to create a
   * {@link WebSecurity} instance
   * @param beanFactory the bean factory to use to retrieve the relevant
   * {@code <SecurityConfigurer<FilterChainProxy, WebSecurityBuilder>} instances used to
   * create the web configuration
   */
  @Autowired(required = false)
  public void setFilterChainProxySecurityConfigurer(ObjectPostProcessor<Object> objectPostProcessor, ConfigurableBeanFactory beanFactory) {
    this.webSecurity = objectPostProcessor.postProcess(new WebSecurity(objectPostProcessor));
    if (this.debugEnabled != null) {
      this.webSecurity.debug(this.debugEnabled);
    }
    List<SecurityConfigurer<Filter, WebSecurity>> webSecurityConfigurers
            = new AutowiredWebSecurityConfigurersIgnoreParents(beanFactory).getWebSecurityConfigurers();
    webSecurityConfigurers.sort(new AnnotationAwareOrderComparator());
    Integer previousOrder = null;
    Object previousConfig = null;
    for (SecurityConfigurer<Filter, WebSecurity> config : webSecurityConfigurers) {
      Integer order = AnnotationAwareOrderComparator.lookupOrder(config);
      if (previousOrder != null && previousOrder.equals(order)) {
        throw new IllegalStateException("@Order on WebSecurityConfigurers must be unique. Order of " + order
                + " was already used on " + previousConfig + ", so it cannot be used on " + config + " too.");
      }
      previousOrder = order;
      previousConfig = config;
    }
    for (SecurityConfigurer<Filter, WebSecurity> webSecurityConfigurer : webSecurityConfigurers) {
      this.webSecurity.apply(webSecurityConfigurer);
    }
  }

  @Autowired(required = false)
  void setFilterChains(List<SecurityFilterChain> securityFilterChains) {
    this.securityFilterChains = securityFilterChains;
  }

  @Autowired(required = false)
  void setWebSecurityCustomizers(List<WebSecurityCustomizer> webSecurityCustomizers) {
    this.webSecurityCustomizers = webSecurityCustomizers;
  }

  @Bean
  public static RsaKeyConversionServicePostProcessor conversionServicePostProcessor() {
    return new RsaKeyConversionServicePostProcessor();
  }

  @Override
  public void setImportMetadata(AnnotationMetadata importMetadata) {
    MergedAnnotation<EnableWebSecurity> annotation = importMetadata.getAnnotation(EnableWebSecurity.class);
    this.debugEnabled = annotation.getBoolean("debug");
    if (this.webSecurity != null) {
      this.webSecurity.debug(this.debugEnabled);
    }
  }

  /**
   * A custom version of the Infra provided AnnotationAwareOrderComparator that uses
   * {@link AnnotationUtils#findAnnotation(Class, Class)} to look on super class
   * instances for the {@link Order} annotation.
   *
   * @author Rob Winch
   */
  private static final class AnnotationAwareOrderComparator extends OrderComparator {

    @Override
    public int getOrder(@Nullable Object obj) {
      return lookupOrder(obj);
    }

    private static int lookupOrder(@Nullable Object obj) {
      if (obj instanceof Ordered) {
        return ((Ordered) obj).getOrder();
      }
      if (obj != null) {
        Class<?> clazz = ((obj instanceof Class) ? (Class<?>) obj : obj.getClass());
        Order order = AnnotationUtils.findAnnotation(clazz, Order.class);
        if (order != null) {
          return order.value();
        }
      }
      return Ordered.LOWEST_PRECEDENCE;
    }

  }

}
