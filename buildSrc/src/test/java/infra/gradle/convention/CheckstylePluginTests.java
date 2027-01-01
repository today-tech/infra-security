/*
 * Copyright 2026 - 2027 the TODAY authors.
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

package infra.gradle.convention;

import org.gradle.api.Project;
import org.gradle.api.plugins.quality.Checkstyle;
import org.gradle.api.plugins.quality.CheckstyleExtension;
import org.gradle.api.tasks.SourceSetContainer;
import org.gradle.testfixtures.ProjectBuilder;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;

import static org.assertj.core.api.Assertions.assertThat;

class CheckstylePluginTests {

  @Test
  void configuresJavaSubprojectsAndSourceSetsAddedLater(@TempDir Path directory) throws IOException {
    Path config = Files.createDirectories(directory.resolve("src/checkstyle")).toRealPath();
    Project root = ProjectBuilder.builder().withProjectDir(directory.toFile()).build();
    Project module = ProjectBuilder.builder().withParent(root).withName("module").build();
    module.getPluginManager().apply(CheckstylePlugin.class);
    module.getPluginManager().apply("java");
    module.getExtensions().getByType(SourceSetContainer.class).create("integrationTest");

    CheckstyleExtension extension = module.getExtensions().getByType(CheckstyleExtension.class);
    assertThat(extension.getToolVersion()).isEqualTo("14.5.0");
    for (String name : new String[] { "checkstyleMain", "checkstyleTest", "checkstyleIntegrationTest" }) {
      Checkstyle task = module.getTasks().named(name, Checkstyle.class).get();
      assertThat(task.getConfigDirectory().get().getAsFile().toPath().toRealPath()).isEqualTo(config);
      assertThat(task.getMaxHeapSize().get()).isEqualTo("1g");
    }
  }

  @Test
  void skipsJavaProjectsWithoutSharedConfiguration(@TempDir Path directory) {
    Project project = ProjectBuilder.builder().withProjectDir(directory.toFile()).build();
    project.getPluginManager().apply("java");
    project.getPluginManager().apply(CheckstylePlugin.class);

    assertThat(project.getPluginManager().hasPlugin("checkstyle")).isFalse();
  }

}
