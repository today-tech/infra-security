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

package infra.security.config.test;

import org.jspecify.annotations.Nullable;

import java.io.Closeable;
import java.util.ArrayList;
import java.util.List;
import java.util.function.Consumer;

import infra.beans.factory.annotation.AutowiredAnnotationBeanPostProcessor;
import infra.context.ConfigurableApplicationContext;
import infra.context.annotation.AnnotationConfigApplicationContext;
import infra.context.support.ClassPathXmlApplicationContext;
import infra.security.config.BeanIds;
import infra.security.config.util.InMemoryXmlWebApplicationContext;
import infra.test.context.web.GenericXmlWebContextLoader;
import infra.test.web.mock.MockMvc;
import infra.test.web.mock.request.MockRequestCustomizer;
import infra.test.web.mock.setup.ConfigurableMockMvcBuilder;
import infra.test.web.mock.setup.MockMvcBuilders;
import infra.test.web.mock.setup.MockMvcConfigurer;
import infra.web.Filter;
import infra.web.FilterChain;
import infra.web.ServerHttpExchange;
import infra.web.filter.GenericFilterBean;
import infra.web.mock.api.MockContext;

import static infra.security.test.web.servlet.setup.SecurityMockMvcConfigurers.infraSecurity;

/**
 * @author Rob Winch
 */
public class InfraTestContext implements Closeable {

  private Object test;

  private ConfigurableApplicationContext context;

  private List<Filter> filters = new ArrayList<>();

  private DeferAddFilter deferAddFilter = new DeferAddFilter();

  private List<Consumer<ConfigurableApplicationContext>> postProcessors = new ArrayList<>();

  public InfraTestContext(Object test) {
    setTest(test);
  }

  public void setTest(Object test) {
    this.test = test;
  }

  @Override
  public void close() {
    try {
      this.context.close();
    }
    catch (Exception ex) {
    }
  }

  public InfraTestContext context(ConfigurableApplicationContext context) {
    this.context = context;
    return this;
  }

  public InfraTestContext register(Class<?>... classes) {
    AnnotationConfigApplicationContext applicationContext = new AnnotationConfigApplicationContext();
    applicationContext.register(classes);
    this.context = applicationContext;
    return this;
  }

  public InfraTestContext testConfigLocations(String... configLocations) {
    GenericXmlWebContextLoader loader = new GenericXmlWebContextLoader();
    String[] locations = loader.processLocations(this.test.getClass(), configLocations);
    return configLocations(locations);
  }

  public InfraTestContext configLocations(String... configLocations) {
    ClassPathXmlApplicationContext context = new ClassPathXmlApplicationContext();
    context.setConfigLocations(configLocations);
    this.context = context;
    return this;
  }

  public InfraTestContext context(String configuration) {
    this.context = new InMemoryXmlWebApplicationContext(configuration);
    return this;
  }

  public InfraTestContext postProcessor(Consumer<ConfigurableApplicationContext> contextConsumer) {
    this.postProcessors.add(contextConsumer);
    return this;
  }

  public InfraTestContext mockMvcAfterInfraSecurityOk() {
    this.deferAddFilter.addFilter(new GenericFilterBean() {
      @Override
      public void doFilter(ServerHttpExchange request, FilterChain filterChain) {
        request.setStatus(200);
      }
    });
    return this;
  }

  public InfraTestContext addFilter(Filter filter) {
    this.filters.add(filter);
    return this;
  }

  public ConfigurableApplicationContext getContext() {
    if (!this.context.isRunning()) {
      this.context.refresh();
    }
    return this.context;
  }

  public void autowire() {
    for (Consumer<ConfigurableApplicationContext> postProcessor : this.postProcessors) {
      postProcessor.accept(this.context);
    }
    this.context.refresh();
    if (this.context.containsBean(BeanIds.INFRA_SECURITY_FILTER_CHAIN)) {
      MockMvc mockMvc = MockMvcBuilders.webAppContextSetup(this.context)
              .addFilters(this.filters.toArray(new Filter[0]))
              .apply(infraSecurity())
              .apply(this.deferAddFilter)
              .build();
      this.context.getBeanFactory().registerResolvableDependency(MockMvc.class, mockMvc);
    }
    AutowiredAnnotationBeanPostProcessor bpp = new AutowiredAnnotationBeanPostProcessor();
    bpp.setBeanFactory(this.context.getBeanFactory());
    bpp.processInjection(this.test);
  }

  private static class DeferAddFilter implements MockMvcConfigurer {

    private List<Filter> filters = new ArrayList<>();

    void addFilter(Filter filter) {
      this.filters.add(filter);
    }

    @Override
    public @Nullable MockRequestCustomizer beforeMockMvcCreated(ConfigurableMockMvcBuilder<?> builder, MockContext mockContext) {
      builder.addFilters(this.filters.toArray(new Filter[0]));
      return null;
    }

  }

}
